// Linux private desktop actor memory; no vault format or device key.
// Shared memfd has no filesystem path. Every mapping is locked before a
// caller can obtain data(); failures never fall back to ordinary heap.
#pragma once
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>
#include <fcntl.h>
#include <linux/memfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace mp::secure {
inline constexpr size_t MaxFrame=1536*1024+4096;
inline constexpr int RequiredSeals=F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL;
class LockedMapping final {
  void *address=nullptr;
  size_t length=0;
  int descriptor=-1;
  void closeOnly() noexcept {
    if(address){explicit_bzero(address,length);munlock(address,length);munmap(address,length);}
    if(descriptor>=0)close(descriptor);
    address=nullptr;length=0;descriptor=-1;
  }
  static LockedMapping mapOwned(int fd,size_t length) noexcept {
    LockedMapping out;
    if(fd<0)return out;
    out.descriptor=fd;
    struct stat st{};
    // Same UID, anonymous exact-sized inode with permanent size seals only.
    if(!length||length>MaxFrame||fstat(fd,&st)||!S_ISREG(st.st_mode)||
       st.st_uid!=getuid()||st.st_nlink!=0||st.st_size!=off_t(length)||
       fcntl(fd,F_GET_SEALS)!=RequiredSeals)return {};
    void *p=mmap(nullptr,length,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    if(p==MAP_FAILED)return {};
    // No sensitive reads/writes until all three protections succeed.
    if(mlock(p,length)){munmap(p,length);return {};}
    if(madvise(p,length,MADV_DONTDUMP)||madvise(p,length,MADV_DONTFORK)){
      munlock(p,length);munmap(p,length);return {};
    }
    out.address=p;out.length=length;return out;
  }
public:
  LockedMapping()=default;
  LockedMapping(const LockedMapping&)=delete;
  LockedMapping& operator=(const LockedMapping&)=delete;
  LockedMapping(LockedMapping&& other) noexcept:
    address(std::exchange(other.address,nullptr)),length(std::exchange(other.length,0)),descriptor(std::exchange(other.descriptor,-1)){}
  LockedMapping& operator=(LockedMapping&& other) noexcept{
    if(this!=&other){closeOnly();address=std::exchange(other.address,nullptr);length=std::exchange(other.length,0);descriptor=std::exchange(other.descriptor,-1);}return *this;
  }
  ~LockedMapping(){closeOnly();}
  static LockedMapping create(size_t length) noexcept{
    if(!length||length>MaxFrame)return {};
    const int fd=int(syscall(SYS_memfd_create,"mypass-private-actor",MFD_CLOEXEC|MFD_ALLOW_SEALING));
    if(fd<0)return {};
    if(ftruncate(fd,off_t(length))||fcntl(fd,F_ADD_SEALS,RequiredSeals)){close(fd);return {};}
    return mapOwned(fd,length);
  }
  // Inherited descriptor is explicitly duplicated CLOEXEC; never adopt a
  // caller's arbitrary pathname or descriptor ownership.
  static LockedMapping inherit(int fd,size_t length) noexcept{
    return mapOwned(fcntl(fd,F_DUPFD_CLOEXEC,3),length);
  }
  explicit operator bool() const noexcept{return address!=nullptr;}
  unsigned char *data() noexcept{return static_cast<unsigned char*>(address);}
  const unsigned char *data()const noexcept{return static_cast<const unsigned char*>(address);}
  size_t size()const noexcept{return length;}
  int fd()const noexcept{return descriptor;}
  void clear()noexcept{if(address)explicit_bzero(address,length);}
};
// Called in the newly exec'd headless vault actor BEFORE initialization or
// reading any private frame. MCL_ONFAULT avoids eagerly faulting untouched
// dynamic library pages; it still marks every current/future VMA locked.
inline bool lockAllPages() noexcept{
  if(!mlockall(MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT))return true;
  if(errno!=EINVAL)return false;
  // Older broadly available Linux kernel: same security, eager locking.
  return !mlockall(MCL_CURRENT|MCL_FUTURE);
}
inline bool lockActorProcess() noexcept{
  const rlimit zero{0,0};
  return !setrlimit(RLIMIT_CORE,&zero)&&!prctl(PR_SET_DUMPABLE,0L)&&lockAllPages();
}
}
