/* SPDX-License-Identifier: MIT
 * Private qualification only: actual ELF subprocess emulates documented
 * Bitwarden CLI records, with entirely synthetic credentials and no network.
 * Never installed or linked into the product. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static int equal(const char *a,const char *b){return a&&b&&!strcmp(a,b);}
static int emit(const char *path){FILE *f=fopen(path,"rb");if(!f)return 1;char b[4096];size_t n;while((n=fread(b,1,sizeof b,f)))if(fwrite(b,1,n,stdout)!=n){fclose(f);return 1;}int fail=ferror(f);fclose(f);return fail?1:0;}
int main(int argc,char **argv){
 const char *home=getenv("HOME"),*data=getenv("BITWARDENCLI_APPDATA_DIR"),*session=getenv("BW_SESSION");
 struct stat st;if(argc<3||argc>6||!equal(home,data)||stat(home,&st)||!S_ISDIR(st.st_mode)||(st.st_mode&077)||!equal(argv[argc-1],"--raw"))return 2;
 if(equal(argv[1],"login")){
  if(argc!=3||session||!isatty(0)||!isatty(2))return 2;
  fputs("Synthetic Bitwarden input: ",stderr);fflush(stderr);char marker[64];
  if(!fgets(marker,sizeof marker,stdin)||!equal(marker,"synthetic-source-confirmation\n"))return 2;
  puts("syntheticFixtureSessionToken1234");return 0;
 }
 if(equal(argv[1],"logout"))return argc==3&&!session?0:2;
 if(!equal(session,"syntheticFixtureSessionToken1234"))return 2;
 if(equal(argv[1],"sync")||equal(argv[1],"lock"))return argc==3?0:2;
 if(equal(argv[1],"status")&&argc==3){puts("{\"serverUrl\":\"https://fixture.invalid\",\"userId\":\"00112233-4455-6677-8899-aabbccddeeff\",\"lastSync\":\"synthetic\",\"status\":\"unlocked\"}");return 0;}
 if(!equal(argv[1],"list")||argc<4)return 2;
 if(equal(argv[2],"folders")&&argc==4){puts("[]");return 0;}
 if(!equal(argv[2],"items"))return 2;
 if(argc==4)return emit("/usr/share/mypass/bitwarden-fixture-items.json");
 if(argc==5&&(equal(argv[3],"--trash")||equal(argv[3],"--archived"))){puts("[]");return 0;}
 if(argc==6&&equal(argv[3],"--trash")&&equal(argv[4],"--archived")){puts("[]");return 0;}
 return 2;
}
