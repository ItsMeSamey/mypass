#pragma once
#include "vault_shell.hpp"
#include <QCoreApplication>
#include <QFile>
#include <cstdio>
#include <termios.h>
#include <unistd.h>
#include <cerrno>
#include <csignal>

namespace mp {
inline volatile sig_atomic_t bitwardenImportCanceled=0;
inline void cancelBitwardenImport(int){bitwardenImportCanceled=1;}

// CLI manifests are provisioned only after independent verification of the
// official OSS release. No network download, PATH discovery or unverified CLI.
inline bool approvedBitwarden(QByteArray &path,QByteArray &digest) {
  constexpr auto manifest="/usr/share/mypass/bitwarden-cli.sha256";
  struct stat m{};
  if(lstat(manifest,&m)!=0||!S_ISREG(m.st_mode)||m.st_uid!=0||(m.st_mode&0022)||m.st_size!=65)
    return false;
  QFile file(QString::fromLatin1(manifest));
  if(!file.open(QIODevice::ReadOnly))return false;
  QByteArray raw=file.read(66);
  if(raw.size()!=65||!raw.endsWith('\n'))return false;
  raw.chop(1);
  digest=QByteArray::fromHex(raw);
  if(digest.size()!=32||digest.toHex()!=raw)return false;
  path="/usr/lib/mypass/bitwarden/bw";
  return true;
}
inline bool exactImportCatalog(Catalog &catalog) {
  QProcess process;
  process.setProgram("/usr/bin/mypass");
  process.setArguments({"registry","list"});
  process.setProcessChannelMode(QProcess::SeparateChannels);
  process.start(QIODevice::ReadOnly);
  if(!process.waitForStarted(3000)||!process.waitForFinished(3000)){
    process.kill();process.waitForFinished(1000);return false;
  }
  if(process.exitStatus()!=QProcess::NormalExit||process.exitCode()!=0)return false;
  return parseCatalog(process.readAllStandardOutput(),catalog);
}

// The destination's own password is entered locally into its existing native
// unlock path; the Bitwarden password/MFA never passes through this code.
inline bool readLocalPassword(Buffer &secret) {
  termios original{};
  if(tcgetattr(STDIN_FILENO,&original)!=0)return false;
  termios hidden=original;hidden.c_lflag&=~(ECHO|ECHONL);
  if(tcsetattr(STDIN_FILENO,TCSAFLUSH,&hidden)!=0)return false;
  struct Restore{termios old;~Restore(){tcsetattr(STDIN_FILENO,TCSAFLUSH,&old);}} restore{original};
  std::fputs("Step 1. MyPass vault password: ",stderr);std::fflush(stderr);
  bool ok=false;
  for(;;){
    char c=0;
    const auto n=::read(STDIN_FILENO,&c,1);
    if(n<0&&errno==EINTR){if(bitwardenImportCanceled)break;continue;}
    if(n!=1)break;
    if(c=='\n'||c=='\r'){ok=!secret.bytes.isEmpty();break;}
    if(secret.bytes.size()>=1024)break;
    secret.bytes.append(c);
  }
  std::fputs("\n",stderr);
  return ok;
}
inline int runBitwardenImport() {
  struct sigaction action{},old{};
  action.sa_handler=cancelBitwardenImport;sigemptyset(&action.sa_mask);
  if(sigaction(SIGINT,&action,&old)!=0)return 2;
  struct RestoreSignal{struct sigaction old;~RestoreSignal(){sigaction(SIGINT,&old,nullptr);}} restoreSignal{old};
  bitwardenImportCanceled=0;
  if(!isatty(STDIN_FILENO)||!isatty(STDERR_FILENO)){
    std::fputs("Run this command directly in your terminal.\n",stderr);return 2;
  }
  Catalog catalog;
  if(!exactImportCatalog(catalog)||catalog.unavailable||catalog.vaults.isEmpty()){
    std::fputs("No available MyPass vault. Open MyPass first.\n",stderr);return 2;
  }
  const VaultChoice *choice=nullptr;
  for(const auto &candidate:catalog.vaults) if(candidate.slot==catalog.selected)choice=&candidate;
  if(!choice&&catalog.vaults.size()==1)choice=&catalog.vaults.first();
  if(!choice){std::fputs("Select the destination vault in MyPass first.\n",stderr);return 2;}
  VaultDir directory(choice->slot);
  Id origin{};PendingWrite pending;
  if(directory.inspect()!=Presence::Existing||!directory.prepare(false,origin,pending)||
      origin!=choice->origin||pending.id!=Id{}){
    std::fputs("That vault is in use or needs reconciliation. Close MyPass and try again.\n",stderr);return 2;
  }
  const auto link=directory.observeLink(origin);
  const bool linked=link.state==LinkState::Linked;
  if(!linked && link.state!=LinkState::Unlinked){
    std::fputs("Cannot verify the sync link. Nothing was imported.\n",stderr);return 2;
  }
  QByteArray cli,digest;
  struct stat info{};
  const bool offline=lstat((directory.path()+".bitwarden-import").constData(),&info)==0;
  if(offline){
    // The zero digest selects local replay only. Rust verifies the file and its contents.
    cli="/usr/bin/mypass";
    digest=QByteArray(32,0);
    std::fputs("Using the encrypted Bitwarden copy on this device. No Bitwarden sign-in is needed.\n",stderr);
  }else{
    if(errno!=ENOENT){
      std::fputs("Cannot check for a previous Bitwarden import. Nothing was imported.\n",stderr);return 2;
    }
    if(!approvedBitwarden(cli,digest)||digest==QByteArray(32,0)){
      std::fputs("The verified official Bitwarden CLI is missing or invalid.\n",stderr);return 2;
    }
    std::fputs("After MyPass unlock, sign in with your Bitwarden email and master password.\n"
               "MyPass will keep an encrypted copy of all retrieved records on this device,\n"
               "including rejected items, even if you cancel at review.\n",stderr);
  }
  auto unchanged=[&] {
    const auto now=directory.observeLink(origin);
    return directory.check(false) && now.state==link.state && now.account==link.account &&
           now.device==link.device && now.inode==link.inode;
  };
  QByteArray runtime=qgetenv("XDG_RUNTIME_DIR");
  if(runtime.isEmpty()){std::fputs("No private runtime directory.\n",stderr);return 2;}
  Session session;
  if(session.open(directory.path())!=MYPASS_OK){std::fputs("Could not open the vault.\n",stderr);return 2;}
  {
    Buffer localPassword;
    if(!readLocalPassword(localPassword))return 2;
    Buffer input;
    if(linked) {
      input.bytes.reserve(80+localPassword.bytes.size());
      input.bytes.append(link.account).append(reinterpret_cast<const char*>(origin.data()),16).append(localPassword.bytes);
    }
    const auto auth=linked ? session.call(MYPASS_UNLOCK_LINKED,input.bytes)
                           : session.call(MYPASS_UNLOCK,localPassword.bytes);
    if(auth.status!=MYPASS_OK){std::fputs("MyPass unlock failed.\n",stderr);return 2;}
  }
  const auto proof=session.call(MYPASS_RECONCILE,QByteArray(reinterpret_cast<const char*>(origin.data()),16));
  if(!receiptMatches({MYPASS_CREATE,origin,{}},proof)||!directory.check(false)){
    std::fputs("The destination vault could not be verified.\n",stderr);return 2;
  }
  Id job{};
  if(session.beginImport(cli,digest,runtime,STDIN_FILENO,STDERR_FILENO,job)!=MYPASS_OK){
    std::fputs(offline ? "Could not open the encrypted Bitwarden copy. Nothing was imported.\n"
                       : "Could not start the verified Bitwarden client. Nothing was imported.\n",stderr);return 2;
  }
  std::array<uint64_t,15> counts{};
  int status;
  for(;;){
    if(bitwardenImportCanceled){session.cancelImport(job);std::fputs("Canceled. Nothing was imported.\n",stderr);return 0;}
    status=session.reviewImport(job,counts);
    if(status!=1)break;
    QThread::msleep(100);
  }
  if(status!=MYPASS_OK){
    std::fputs(offline ? "Could not verify or read the encrypted Bitwarden copy. Nothing was imported.\n"
                       : "Could not retrieve or prepare the Bitwarden records. Nothing was imported.\n",stderr);return 2;
  }
  if(!counts[0]){
    std::fputs(offline ? "The encrypted Bitwarden copy contains no records. Nothing was imported.\n"
                       : "Bitwarden returned no records. Check your account and server region. Nothing was imported.\n",stderr);
    session.cancelImport(job);return 2;
  }
  std::fprintf(stderr,"%llu supported items, %llu passkeys.\n",
      static_cast<unsigned long long>(counts[1]),static_cast<unsigned long long>(counts[2]));
  if(counts[3]){
    std::fprintf(stderr,"%llu items will be skipped and kept in the encrypted local copy.\n",
        static_cast<unsigned long long>(counts[3]));
    static constexpr const char *reasons[]{"malformed","unsupported type","shared organization","attachments",
       "unsupported re-prompt","unsupported passkey","duplicate item","duplicate passkey","missing folder","outside supported limits"};
    for(size_t i=0;i<10;++i)if(counts[i+5])std::fprintf(stderr,"%llu %s\n",
        static_cast<unsigned long long>(counts[i+5]),reasons[i]);
  }
  if(!counts[1]){
    session.cancelImport(job);
    std::fputs("No supported items. Nothing was imported.\n",stderr);return 2;
  }
  if(counts[4]){
    if(session.setImportDefault(job,0)!=MYPASS_OK){
      session.cancelImport(job);std::fputs("Website rules could not be applied. Nothing was imported.\n",stderr);return 2;
    }
    std::fprintf(stderr,"%llu websites inherit base-domain matching. Change Match in the website editor after import.\n",
      static_cast<unsigned long long>(counts[4]));
  }
  std::fprintf(stderr,"Import %llu supported items into the selected vault? [y/N] ",
      static_cast<unsigned long long>(counts[1]));std::fflush(stderr);
  char choiceText[16]{};
  if(bitwardenImportCanceled||!std::fgets(choiceText,sizeof choiceText,stdin)||(choiceText[0]!='y'&&choiceText[0]!='Y')||
      (choiceText[1]!='\n'&&choiceText[1]!='\r')){
    session.cancelImport(job);std::fputs("Canceled. Nothing was imported.\n",stderr);return 0;
  }
  if(!unchanged()){
    session.cancelImport(job);std::fputs("The destination vault or sync link changed. Nothing was imported.\n",stderr);return 2;
  }
  if(linked){
    std::fputs("Checking linked devices…\n",stderr);
    const auto proof=session.call(MYPASS_EXCHANGE_PORTABLE,link.account);
    if((proof.status!=MYPASS_OK && proof.status!=MYPASS_COMMITTED) ||
       proof.payload.bytes!=QByteArray(1,char(1)) || bitwardenImportCanceled || !unchanged()){
      session.cancelImport(job);
      std::fputs("All linked devices must support the import format. Nothing was imported.\n",stderr);
      return 2;
    }
  }
  quint64 inserted=0;
  status=session.commitImport(job,inserted);
  if(status==MYPASS_OK||status==MYPASS_COMMITTED){
    if(linked && (!unchanged() || session.call(MYPASS_EXCHANGE_PORTABLE,link.account).status<0))
      std::fputs("Saved locally. Sync pending.\n",stderr);
    std::fprintf(stderr,"%llu new items imported. Existing entries preserved.\n",static_cast<unsigned long long>(inserted));
    return 0;
  }
  if(status==MYPASS_IMPORT_CONFLICT)
    std::fputs("Source item conflicts with a previous import. Nothing was changed.\n",stderr);
  else if(status==MYPASS_UNCERTAIN)
    std::fputs("Could not confirm completion. Re-running the same import will not duplicate entries.\n",stderr);
  else std::fputs("Import failed. No source items were changed.\n",stderr);
  return 2;
}

} // namespace mp
