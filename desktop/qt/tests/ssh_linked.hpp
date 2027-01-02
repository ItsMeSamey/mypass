// SPDX-License-Identifier: MIT
#pragma once
#include "../ssh_server.hpp"

// The synthetic Rust import fixture launches this test. OpenSSH verifies
// the signature using only a public key and the agent socket.
inline bool testSshLinked() {
#define SSH_CHECK(expr) do { if (!(expr)) { fprintf(stderr,"SSH fixture failure line %d\n",__LINE__); return false; } } while(false)
  const auto root=qEnvironmentVariable("XDG_RUNTIME_DIR");
  SSH_CHECK(QFileInfo(root).fileName().startsWith("mypass-ssh-test.") &&
            QFileInfo(root).ownerId()==geteuid() && root==qEnvironmentVariable("HOME") &&
            root==qEnvironmentVariable("XDG_CONFIG_HOME") && root==qEnvironmentVariable("XDG_DATA_HOME"));
  const auto path=QFile::encodeName(root+"/vault");
  QSettings("ItsMeSamey","MyPass").setValue("resume/stay/"+QString::fromLatin1(
      QCryptographicHash::hash(path,QCryptographicHash::Sha256).toHex()),false);
  mp::Id origin{};
  origin.fill(1);
  mp::Window w(path,origin);
  struct Shell {
    mp::Window &w;
    mp::Window *sshWindow(){return w.canOfferSsh()?&w:nullptr;}
  } shell{w};
  mp::ssh_agent::Server<Shell,mp::Window> agent(shell);
  w.revokeSsh=[&]{agent.revokeConnections();};
  const auto cleanup=qScopeGuard([&]{w.revokeSsh={}; agent.shutdown();});
  w.show();
  QApplication::setActiveWindow(&w);
  auto wait=[](auto predicate){
    QDeadlineTimer timeout(20000);
    do {
      QCoreApplication::processEvents();
      QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
      if(predicate())return true;
      QThread::msleep(3);
    }while(!timeout.hasExpired());
    return false;
  };
  enum Mode {Blocked,List,Reject,Wrong,Sign,Lock};
  auto client=[&](Mode mode){
    QProcess p;
    QProcessEnvironment env;
    env.insert("HOME",root);
    env.insert("SSH_AUTH_SOCK",root+"/mypass-ssh-agent.socket");
    p.setProcessEnvironment(env);
    const bool signing=mode>=Reject;
    p.start("/usr/bin/ssh-add",signing?QStringList{"-T",root+"/ed25519.pub"}:QStringList{"-L"});
    SSH_CHECK(p.waitForStarted());
    bool prompted=false,protectedProof=mode!=Sign&&mode!=Wrong;
    SSH_CHECK(wait([&]{
      auto *dialog=w.findChild<QDialog*>("sshApproval");
      if (!prompted && dialog && dialog->isVisible()){
        prompted=true;
        if(mode==Lock)w.deactivate();
        else if(mode==Sign||mode==Wrong){
          auto *field=dialog->findChild<QLineEdit*>();
          auto *buttons=dialog->findChild<QDialogButtonBox*>();
          auto *approve=buttons?buttons->button(QDialogButtonBox::Ok):nullptr;
          const QString input=mode==Sign?"only synthetic":"wrong";
          if(field&&approve){
            QTest::keyClicks(field,input);
            protectedProof=mp::fixtureMasterEquals(field,input)&&
              field->text()==QString(input.size(),QChar(0x2022))&&approve->isEnabled();
          }
          if(protectedProof)approve->click();else dialog->reject();
        }else dialog->reject();
      }
      return p.state()==QProcess::NotRunning;
    }));
    SSH_CHECK(prompted==signing && protectedProof && p.exitStatus()==QProcess::NormalExit);
    SSH_CHECK((p.exitCode()==0)==(mode==List||mode==Sign));
    auto out=p.readAllStandardOutput();
    if(mode==List) {
      SSH_CHECK(out.count('\n')==2);
      for(auto kind:{"ed25519","rsa"}) {
        QFile pub(root+"/"+kind+".pub");
        SSH_CHECK(pub.open(QIODevice::ReadOnly));
        SSH_CHECK(out.contains(pub.readAll().split(' ').at(1)));
      }
    } else SSH_CHECK(out.isEmpty());
    return true;
  };
  auto pw=w.findChild<QLineEdit*>("password");
  auto submit=w.findChild<QPushButton*>("enter");
  auto toggle=w.findChild<QAction*>("sshAgent");
  SSH_CHECK(pw && submit && toggle && !toggle->isChecked());
  SSH_CHECK(mp::fixtureSetMaster(pw,"only synthetic"));
  submit->click();
  SSH_CHECK(wait([&]{return w.settled() && w.findChild<QToolButton*>("newItem")->isVisible();}));
  SSH_CHECK(client(Blocked));
  toggle->trigger();
  SSH_CHECK(wait([&]{return w.canOfferSsh();}));
  SSH_CHECK(client(List));
  SSH_CHECK(client(Reject));
  SSH_CHECK(client(Wrong));
  SSH_CHECK(client(Sign));
  SSH_CHECK(client(Lock));
  SSH_CHECK(wait([&]{return w.canSwitch();}));
  SSH_CHECK(client(Blocked));
  fprintf(stderr,"OpenSSH list, refusal, password, verified signature and lock passed\n");
  return true;
#undef SSH_CHECK
}
