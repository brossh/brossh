









#ifndef LFTP_SHIM_H
#define LFTP_SHIM_H

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#include <string>


#define NO_SIZE ((off_t)-1L)
#define NO_DATE ((time_t)-1L)


#define _(s) (s)
#define N_(s) (s)
#define LogRecvF(...) ((void)0)
#define LogError(...) ((void)0)


class xstring
{
   std::string s;
public:
   xstring() {}
   xstring(const char *c) { if(c) s.assign(c); }
   xstring(const xstring &o) : s(o.s) {}
   xstring &operator=(const xstring &o) { s=o.s; return *this; }
   operator const char *() const { return s.c_str(); }
   const char *get() const { return s.c_str(); }
   char *get_non_const() { return &s[0]; }
   size_t length() const { return s.size(); }
   xstring &set(const char *c) { if(c) s.assign(c); else s.clear(); return *this; }
   xstring &set(const xstring &o) { s=o.s; return *this; }
   xstring &nset(const char *c,int len) { if(c) s.assign(c,len); else s.clear(); return *this; }
   static const xstring &get_tmp(const char *c,int len)
   {
      static thread_local xstring t;
      t.nset(c,len);
      return t;
   }
};


class Buffer
{
   std::string buffer;
   size_t buffer_ptr=0;
   bool eof=false;
   const unsigned char *at(int offset) const
   {
      return (const unsigned char *)buffer.data()+buffer_ptr+offset;
   }
public:
   int Size() const { return (int)(buffer.size()-buffer_ptr); }
   bool Eof() const { return eof; }
   void PutEOF() { eof=true; }
   void Get(const char **buf,int *size) const { *buf=buffer.data()+buffer_ptr; *size=Size(); }
   void Skip(int len) { buffer_ptr+=len; if(buffer_ptr>buffer.size()) buffer_ptr=buffer.size(); }
   void Put(const char *buf,int size) { buffer.append(buf,size); }
   void Put(const char *buf) { Put(buf,(int)strlen(buf)); }


   unsigned long long UnpackUINT64BE(int offset=0) const
   {
      if(Size()-offset<8) return 0;
      unsigned long long r=0;
      for(int i=0;i<8;i++) r=(r<<8)|at(offset)[i];
      return r;
   }
   unsigned UnpackUINT32BE(int offset=0) const
   {
      if(Size()-offset<4) return 0;
      const unsigned char *p=at(offset);
      return ((unsigned)p[0]<<24)|((unsigned)p[1]<<16)|((unsigned)p[2]<<8)|p[3];
   }
   unsigned UnpackUINT8(int offset=0) const { return Size()-offset<1 ? 0 : at(offset)[0]; }
   long long UnpackINT64BE(int offset=0) const { return (long long)UnpackUINT64BE(offset); }
   int UnpackINT32BE(int offset=0) const { return (int)UnpackUINT32BE(offset); }

   void PackUINT64BE(unsigned long long d)
   {
      for(int i=7;i>=0;i--) buffer.push_back((char)((d>>(8*i))&0xff));
   }
   void PackUINT32BE(unsigned d)
   {
      for(int i=3;i>=0;i--) buffer.push_back((char)((d>>(8*i))&0xff));
   }
   void PackUINT8(unsigned d) { buffer.push_back((char)(d&0xff)); }
   void PackINT64BE(long long d) { PackUINT64BE((unsigned long long)d); }
   void PackINT32BE(int d) { PackUINT32BE((unsigned)d); }
};

#endif
