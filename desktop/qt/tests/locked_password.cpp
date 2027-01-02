#define MYPASS_TEST_HARNESS
#include "../locked_password.hpp"
#include "../locked_display.hpp"
#include <QImage>
#include <QTest>
#include <QProcess>
#include <cstdio>
#define CHECK(x) do{if(!(x)){std::fprintf(stderr,"locked password fixture line %d\n",__LINE__);return 1;}}while(0)
int main(int argc,char**argv){
  QApplication app(argc,argv);
  mp::LockedPasswordEdit field;field.show();field.activateWindow();field.setFocus();
  if(app.arguments().contains("--fail-lock")){
    rlimit limit{0,0};CHECK(!setrlimit(RLIMIT_MEMLOCK,&limit));
    QTest::keyClicks(&field,"synthetic");CHECK(!field.secretValid()&&field.text().isEmpty()&&!field.takeSecret());
    std::fputs("PASS actual locked input limit fail closed\n",stderr);return 0;
  }
  QTest::keyClicks(&field,"alpha");CHECK(field.fixtureEquals(u"alpha")&&field.text()==QString(5,QChar(0x2022)));
  field.setSelection(1,2);QTest::keyClick(&field,Qt::Key_Backspace);CHECK(field.fixtureEquals(u"aha"));
  field.setCursorPosition(1);QTest::keyClick(&field,Qt::Key_Delete);CHECK(field.fixtureEquals(u"aa"));
  field.setCursorPosition(2);app.clipboard()->setText("beta");QTest::keyClick(&field,Qt::Key_V,Qt::ControlModifier);
  CHECK(field.fixtureEquals(u"aabeta")&&field.text()==QString(6,QChar(0x2022)));app.clipboard()->clear();
  QInputMethodEvent ime;ime.setCommitString(QString::fromUtf8("é"));QCoreApplication::sendEvent(&field,&ime);
  CHECK(field.fixtureEquals(u"aabetaé")&&field.text()==QString(7,QChar(0x2022)));
  auto secret=field.takeSecret();CHECK(secret&&secret->bytes()==QByteArray("aabeta\xc3\xa9")&&field.text().isEmpty());
  auto mirror=mp::secure::LockedMapping::inherit(secret->fd(),size_t(secret->bytes().size()));CHECK(mirror);
  QProcess reader;reader.setStandardInputFile("/proc/self/fd/"+QString::number(secret->fd()));
  reader.start("/usr/bin/cat",QStringList{});CHECK(reader.waitForFinished(5000)&&reader.exitCode()==0&&reader.readAllStandardOutput()==secret->bytes());
  secret->clear();for(size_t i=0;i<8;++i)CHECK(mirror.data()[i]==0);
  mp::LockedDisplay label;label.resize(240,50);label.setWordWrap(true);label.show();
  const auto blank=label.grab().toImage();
  CHECK(label.setSecret(u"synthetic-visible")&&label.text().isEmpty()&&mp::fixtureDisplay(&label)=="synthetic-visible");
  const auto visible=label.grab().toImage();CHECK(!visible.isNull()&&visible!=blank);
  label.clearSecret();CHECK(label.text().isEmpty()&&mp::fixtureDisplay(&label).isEmpty()&&label.grab().toImage()==blank);
  std::fputs("PASS actual locked input editing paste IME transfer wipe and revealed model pixels\n",stderr);return 0;
}
