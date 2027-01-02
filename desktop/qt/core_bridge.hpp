// Session-owned private secure actor transport. Only the explicit synthetic
// revocation fixture retains direct mock ABI calls; real linked UI uses child.
#pragma once
class CoreBridge final {
#ifdef MYPASS_TEST_DIRECT_ABI
  Buffer bytes;
#else
  secure::ActorClient actor;
  Id copied{};
  size_t copiedLength=0;bool copiedBootLinked=false;
  static QByteArray executable(){
#ifdef MYPASS_TEST_ACTOR
    return QByteArray(MYPASS_TEST_ACTOR);
#elif defined(MYPASS_PEER_APPROVED)
    struct stat installed{},self{};
    if(lstat("/usr/bin/mypass",&installed)||stat("/proc/self/exe",&self)||
      !S_ISREG(installed.st_mode)||installed.st_uid!=0||(installed.st_mode&022)||
      installed.st_dev!=self.st_dev||installed.st_ino!=self.st_ino)return {};
    return QByteArrayLiteral("/usr/bin/mypass");
#else
    char path[4096];const auto n=readlink("/proc/self/exe",path,sizeof(path));
    return n>0&&n<ssize_t(sizeof(path))?QByteArray(path,n):QByteArray();
#endif
  }
  bool prepare(const Id&owner,size_t n=0){
    copied={};copiedLength=0;copiedBootLinked=false;
    if(!actor.begin(n))return false;secure::put(actor.meta(),owner);return true;
  }
  int32_t command(secure::Call op,uint32_t n=0,uint32_t* length=nullptr,const int*fds=nullptr,size_t count=0){
    uint32_t actual=0;const auto rc=actor.call(op,n,actual,fds,count);if(length)*length=actual;
    else if(actual){actor.finish();return MYPASS_UNCERTAIN;}return rc;
  }
#endif
public:
  CoreBridge()=default;CoreBridge(const CoreBridge&)=delete;CoreBridge&operator=(const CoreBridge&)=delete;
  void clear(){
#ifdef MYPASS_TEST_DIRECT_ABI
    wipe(bytes.bytes);
#else
    actor.clear();copied={};copiedLength=0;copiedBootLinked=false;
#endif
  }
  int open(const QByteArray&path,Id&owner,Id&session){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_open(reinterpret_cast<const uint8_t*>(path.constData()),size_t(path.size()),owner.data(),session.data());
#else
    const auto program=executable();
    if(program.isEmpty()||path.isEmpty()||path.size()>4096||!actor.start(program.constData()))return MYPASS_RESOURCE;
    if(!actor.begin(size_t(path.size()))){actor.finish();return MYPASS_RESOURCE;}
    std::memcpy(actor.data(),path.constData(),size_t(path.size()));
    const int rc=command(secure::Call::Open,uint32_t(path.size()));
    if(rc==MYPASS_OK){owner=secure::id(actor.meta());session=secure::id(actor.meta()+16);}
    clear();if(rc!=MYPASS_OK)actor.finish();return rc;
#endif
  }
  int lock(const Id&owner,const Id&expected,Id&next){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_lock_exact(owner.data(),expected.data(),next.data());
#else
    if(!prepare(owner))return MYPASS_CLOSED;secure::put(actor.meta()+16,expected);
    const int rc=command(secure::Call::Lock);if(rc==MYPASS_OK)next=secure::id(actor.meta()+16);clear();return rc;
#endif
  }
  int close(const Id&owner){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_close_join(owner.data());
#else
    if(!actor.active())return actor.retired()?MYPASS_OK:MYPASS_UNCERTAIN;
    if(!prepare(owner)){actor.finish();return MYPASS_CLOSED;}
    const int rc=command(secure::Call::Close);const bool terminal=actor.finish();copied={};copiedLength=0;copiedBootLinked=false;
    return rc==MYPASS_OK&&!terminal?MYPASS_UNCERTAIN:rc;
#endif
  }
  uint8_t* packet(const Id&owner,size_t n){
#ifdef MYPASS_TEST_DIRECT_ABI
    Q_UNUSED(owner);wipe(bytes.bytes);bytes.bytes.resize(qsizetype(n));return reinterpret_cast<uint8_t*>(bytes.bytes.data());
#else
    return prepare(owner,n)?actor.data():nullptr;
#endif
  }
  int submit(const Id&owner,size_t n){
#ifdef MYPASS_TEST_DIRECT_ABI
    const auto rc=mypass_local_v2_submit(owner.data(),reinterpret_cast<const uint8_t*>(bytes.bytes.constData()),n);clear();return rc;
#else
    Q_UNUSED(owner);const auto op=n>=59&&actor.data()[42]==MYPASS_UNLOCK_BOOT?secure::Call::BootSubmit:secure::Call::Submit;
    const auto rc=command(op,uint32_t(n));clear();return rc;
#endif
  }
  int cancel(const Id&owner,const Id&expected,const Id&request){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_cancel(owner.data(),expected.data(),request.data());
#else
    if(!prepare(owner))return MYPASS_CLOSED;secure::put(actor.meta()+16,expected);secure::put(actor.meta()+32,request);
    const auto rc=command(secure::Call::Cancel);clear();return rc;
#endif
  }
  int poll(const Id&owner,const Id&expected,const Id&request,Id&lease,size_t&n){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_poll(owner.data(),expected.data(),request.data(),lease.data(),&n);
#else
    if(!prepare(owner))return MYPASS_CLOSED;secure::put(actor.meta()+16,expected);secure::put(actor.meta()+32,request);
    const auto rc=command(secure::Call::Poll);
    if(rc==MYPASS_OK){lease=secure::id(actor.meta()+48);n=size_t(secure::scalar<uint64_t>(actor.meta()+64));}
    clear();return rc;
#endif
  }
  int copy(const Id&owner,const Id&lease,size_t n){
#ifdef MYPASS_TEST_DIRECT_ABI
    Q_UNUSED(owner);wipe(bytes.bytes);bytes.bytes.resize(qsizetype(n));
    return mypass_local_v2_reply_copy(lease.data(),reinterpret_cast<uint8_t*>(bytes.bytes.data()),n);
#else
    if(!prepare(owner,n))return MYPASS_CLOSED;secure::put(actor.meta()+48,lease);uint32_t actual=0;
    const auto rc=command(secure::Call::Copy,uint32_t(n),&actual);
    if(rc==MYPASS_OK&&actual==n){copied=lease;copiedLength=n;copiedBootLinked=actor.meta()[96]==1;return rc;}
    clear();return rc==MYPASS_OK?MYPASS_UNCERTAIN:rc;
#endif
  }
  int release(const Id&owner,const Id&lease){
#ifdef MYPASS_TEST_DIRECT_ABI
    Q_UNUSED(owner);return mypass_local_v2_reply_free(lease.data());
#else
    const bool preserve=copiedLength&&copied==lease;
    if(preserve){if(!actor.preserveReplyMetadata())return MYPASS_CLOSED;secure::put(actor.meta(),owner);}
    else if(!prepare(owner))return MYPASS_CLOSED;
    secure::put(actor.meta()+48,lease);
    const auto rc=command(secure::Call::Free);
    if(!preserve||rc!=MYPASS_OK)clear();
    return rc;
#endif
  }
  const char* reply()const{
#ifdef MYPASS_TEST_DIRECT_ABI
    return bytes.bytes.constData();
#else
    return copiedLength?reinterpret_cast<const char*>(actor.data()):nullptr;
#endif
  }
  bool bootLinked()const{
#ifdef MYPASS_TEST_DIRECT_ABI
    return false;
#else
    return copiedBootLinked;
#endif
  }
  bool bootSave(const Id&owner,const Id&session,const Id&creation,const QByteArray&grant){
#ifdef MYPASS_TEST_DIRECT_ABI
    Q_UNUSED(owner);Q_UNUSED(session);Q_UNUSED(creation);Q_UNUSED(grant);return false;
#else
    if(creation==Id{}||grant.size()!=32||!prepare(owner,32))return false;
    secure::put(actor.meta()+16,session);secure::put(actor.meta()+32,creation);
    std::memcpy(actor.data(),grant.constData(),32);const auto rc=command(secure::Call::BootSave,32);clear();return rc==MYPASS_OK;
#endif
  }
  int importReplay(const Id&owner,const Id&session,Id&job){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_import_replay(owner.data(),session.data(),job.data());
#else
    if(!prepare(owner))return MYPASS_CLOSED;secure::put(actor.meta()+16,session);const auto rc=command(secure::Call::ImportReplay);
    if(rc==MYPASS_OK)job=secure::id(actor.meta()+32);clear();return rc;
#endif
  }
  int importBegin(const Id&owner,const Id&session,const QByteArray&cli,const QByteArray&digest,const QByteArray&runtime,int input,int output,Id&job){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_import_begin(owner.data(),session.data(),reinterpret_cast<const uint8_t*>(cli.constData()),size_t(cli.size()),reinterpret_cast<const uint8_t*>(digest.constData()),reinterpret_cast<const uint8_t*>(runtime.constData()),size_t(runtime.size()),input,output,job.data());
#else
    if(cli.isEmpty()||runtime.isEmpty()||cli.size()>4096||runtime.size()>4096||digest.size()!=32||!prepare(owner,size_t(cli.size()+runtime.size())))return MYPASS_INVALID;
    secure::put(actor.meta()+16,session);std::memcpy(actor.meta()+64,digest.constData(),32);
    secure::putScalar<uint32_t>(actor.meta()+96,uint32_t(cli.size()));secure::putScalar<uint32_t>(actor.meta()+100,uint32_t(runtime.size()));
    std::memcpy(actor.data(),cli.constData(),size_t(cli.size()));std::memcpy(actor.data()+cli.size(),runtime.constData(),size_t(runtime.size()));
    const int fds[]{input,output};const auto rc=command(secure::Call::ImportBegin,uint32_t(cli.size()+runtime.size()),nullptr,fds,2);
    if(rc==MYPASS_OK)job=secure::id(actor.meta()+32);clear();return rc;
#endif
  }
  int importReview(const Id&owner,const Id&session,const Id&job,std::array<uint64_t,15>&counts){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_import_review(owner.data(),session.data(),job.data(),counts.data());
#else
    if(!prepare(owner))return MYPASS_CLOSED;secure::put(actor.meta()+16,session);secure::put(actor.meta()+32,job);uint32_t n=0;
    const auto rc=command(secure::Call::ImportReview,0,&n);
    if(rc==MYPASS_OK&&n==sizeof(counts))std::memcpy(counts.data(),actor.data(),n);
    clear();return rc==MYPASS_OK&&n!=sizeof(counts)?MYPASS_UNCERTAIN:rc;
#endif
  }
  int importDefault(const Id&owner,const Id&session,const Id&job,uint8_t mode){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_import_default(owner.data(),session.data(),job.data(),mode);
#else
    if(!prepare(owner))return MYPASS_CLOSED;secure::put(actor.meta()+16,session);secure::put(actor.meta()+32,job);actor.meta()[64]=mode;
    const auto rc=command(secure::Call::ImportDefault);clear();return rc;
#endif
  }
  int importCancel(const Id&owner,const Id&session,const Id&job){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_import_cancel(owner.data(),session.data(),job.data());
#else
    if(!prepare(owner))return MYPASS_CLOSED;secure::put(actor.meta()+16,session);secure::put(actor.meta()+32,job);
    const auto rc=command(secure::Call::ImportCancel);clear();return rc;
#endif
  }
  int importCommit(const Id&owner,const Id&session,const Id&job,const Id&admission,uint64_t deadline){
#ifdef MYPASS_TEST_DIRECT_ABI
    return mypass_local_v2_import_commit(owner.data(),session.data(),job.data(),admission.data(),deadline);
#else
    if(!prepare(owner))return MYPASS_CLOSED;secure::put(actor.meta()+16,session);secure::put(actor.meta()+32,job);secure::put(actor.meta()+48,admission);secure::putScalar<uint64_t>(actor.meta()+64,deadline);
    const auto rc=command(secure::Call::ImportCommit);clear();return rc;
#endif
  }
};
