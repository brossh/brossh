




extern "C" {

typedef void lsc_reply;

struct lsc_bytes { char *ptr; size_t len; };



struct lsc_attrs {
   unsigned flags;
   int type;
   long long size;
   const char *owner; size_t owner_len;
   const char *group; size_t group_len;
   unsigned uid, gid, permissions;
   long long atime; unsigned atime_nseconds;
   long long createtime; unsigned createtime_nseconds;
   long long mtime; unsigned mtime_nseconds;
   long long ctime; unsigned ctime_nseconds;
   unsigned ace_count;
   unsigned attrib_bits, attrib_bits_valid;
   unsigned char text_hint;
   const char *mime_type; size_t mime_type_len;
   unsigned link_count;
   const char *untranslated_name; size_t untranslated_name_len;
};

}

static lsc_bytes take(Buffer *b)
{
   const char *data; int len;
   b->Get(&data,&len);
   lsc_bytes out{(char*)malloc(len?len:1),(size_t)len};
   memcpy(out.ptr,data,len);
   delete b;
   return out;
}

Buffer *SFtp::Glue_Finish(Packet *p,unsigned id)
{
   Buffer *b=new Buffer;
   p->SetID(id);
   p->ComputeLength();
   p->Pack(b);
   return b;
}

int SFtp::Glue_Unpack(const char *data,int len,int version,Packet **out)
{
   SFtp s;
   s.protocol_version=version;
   Buffer b;
   b.Put(data,len);
   b.PutEOF();
   return s.UnpackPacket(&b,out);
}

static void attrs_in(SFtp::FileAttrs *a,const lsc_attrs *in)
{
   a->flags=in->flags; a->type=in->type; a->size=(off_t)in->size;
   a->owner.nset(in->owner,(int)in->owner_len); a->group.nset(in->group,(int)in->group_len);
   a->uid=in->uid; a->gid=in->gid; a->permissions=in->permissions;
   a->atime=(time_t)in->atime; a->atime_nseconds=in->atime_nseconds;
   a->createtime=(time_t)in->createtime; a->createtime_nseconds=in->createtime_nseconds;
   a->mtime=(time_t)in->mtime; a->mtime_nseconds=in->mtime_nseconds;
   a->ctime=(time_t)in->ctime; a->ctime_nseconds=in->ctime_nseconds;
   a->attrib_bits=in->attrib_bits; a->attrib_bits_valid=in->attrib_bits_valid;
   a->text_hint=in->text_hint;
   a->mime_type.nset(in->mime_type,(int)in->mime_type_len);
   a->link_count=in->link_count;
   a->untranslated_name.nset(in->untranslated_name,(int)in->untranslated_name_len);
}

static void attrs_out(const SFtp::FileAttrs *a,lsc_attrs *o)
{
   o->flags=a->flags; o->type=a->type; o->size=(long long)a->size;
   o->owner=a->owner.get(); o->owner_len=a->owner.length();
   o->group=a->group.get(); o->group_len=a->group.length();
   o->uid=a->uid; o->gid=a->gid; o->permissions=a->permissions;
   o->atime=(long long)a->atime; o->atime_nseconds=a->atime_nseconds;
   o->createtime=(long long)a->createtime; o->createtime_nseconds=a->createtime_nseconds;
   o->mtime=(long long)a->mtime; o->mtime_nseconds=a->mtime_nseconds;
   o->ctime=(long long)a->ctime; o->ctime_nseconds=a->ctime_nseconds;
   o->ace_count=a->ace_count;
   o->attrib_bits=a->attrib_bits; o->attrib_bits_valid=a->attrib_bits_valid;
   o->text_hint=a->text_hint;
   o->mime_type=a->mime_type.get(); o->mime_type_len=a->mime_type.length();
   o->link_count=a->link_count;
   o->untranslated_name=a->untranslated_name.get(); o->untranslated_name_len=a->untranslated_name.length();
}



struct Glue
{
   static lsc_bytes pack_init(unsigned version)
   {
      SFtp::Request_INIT r(version);
      return take(SFtp::Glue_Finish(&r,0));
   }


   static lsc_bytes pack_string(unsigned id,int type,const char *s,size_t len)
   {
      xstring x; x.nset(s,(int)len);
      switch(type)
      {
      case SFtp::SSH_FXP_CLOSE:    { SFtp::Request_CLOSE r(x);    return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_READDIR:  { SFtp::Request_READDIR r(x);  return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_OPENDIR:  { SFtp::Request_OPENDIR r(x);  return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_REMOVE:   { SFtp::Request_REMOVE r(x);   return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_RMDIR:    { SFtp::Request_RMDIR r(x);    return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_READLINK: { SFtp::Request_READLINK r(x); return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_REALPATH: { SFtp::Request_REALPATH r(x); return take(SFtp::Glue_Finish(&r,id)); }
      }
      return lsc_bytes{0,0};
   }


   static lsc_bytes pack_stat(unsigned id,int type,const char *s,size_t len,unsigned flags,int version)
   {
      xstring x; x.nset(s,(int)len);
      switch(type)
      {
      case SFtp::SSH_FXP_STAT:  { SFtp::Request_STAT r(x,flags,version);  return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_LSTAT: { SFtp::Glue_LSTAT r(x,flags,version);    return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_FSTAT: { SFtp::Request_FSTAT r(x,flags,version); return take(SFtp::Glue_Finish(&r,id)); }
      }
      return lsc_bytes{0,0};
   }


   static lsc_bytes pack_open(unsigned id,const char *path,unsigned pflags,unsigned desired_access,unsigned flags,const lsc_attrs *attrs,int version)
   {
      SFtp::Request_OPEN r(path,pflags,desired_access,flags,version);
      if(attrs) attrs_in(&r.attrs,attrs);
      return take(SFtp::Glue_Finish(&r,id));
   }

   static lsc_bytes pack_read(unsigned id,const char *h,size_t hlen,long long offset,unsigned len)
   {
      xstring x; x.nset(h,(int)hlen);
      SFtp::Request_READ r(x,(off_t)offset,len);
      return take(SFtp::Glue_Finish(&r,id));
   }

   static lsc_bytes pack_write(unsigned id,const char *h,size_t hlen,long long offset,const char *data,unsigned len)
   {
      xstring x; x.nset(h,(int)hlen);
      SFtp::Request_WRITE r(x,(off_t)offset,data,len);
      return take(SFtp::Glue_Finish(&r,id));
   }


   static lsc_bytes pack_attrs_request(unsigned id,int type,const char *s,size_t len,const lsc_attrs *attrs,int version)
   {
      xstring x; x.nset(s,(int)len);
      switch(type)
      {
      case SFtp::SSH_FXP_MKDIR:    { SFtp::Request_MKDIR r(x,version);    attrs_in(&r.attrs,attrs); return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_SETSTAT:  { SFtp::Request_SETSTAT r(x,version);  attrs_in(&r.attrs,attrs); return take(SFtp::Glue_Finish(&r,id)); }
      case SFtp::SSH_FXP_FSETSTAT: { SFtp::Request_FSETSTAT r(x,version); attrs_in(&r.attrs,attrs); return take(SFtp::Glue_Finish(&r,id)); }
      }
      return lsc_bytes{0,0};
   }


   static lsc_bytes pack_rename(unsigned id,const char *from,const char *to,unsigned flags,int version)
   {
      SFtp::Request_RENAME r(from,to,flags,version);
      return take(SFtp::Glue_Finish(&r,id));
   }

   static lsc_bytes pack_symlink(unsigned id,const char *oldpath,const char *newpath)
   {
      SFtp::Request_SYMLINK r(oldpath,newpath);
      return take(SFtp::Glue_Finish(&r,id));
   }


   static lsc_bytes pack_link(unsigned id,const char *existing,const char *new_link,int symbolic)
   {
      SFtp::Request_LINK r(existing,new_link,symbolic!=0);
      return take(SFtp::Glue_Finish(&r,id));
   }


   static lsc_bytes pack_file_attrs(const lsc_attrs *attrs,int version)
   {
      SFtp::FileAttrs a;
      attrs_in(&a,attrs);
      Buffer *b=new Buffer; a.Pack(b,version);
      return take(b);
   }


   static int unpack(const char *data,size_t len,int version,lsc_reply **out)
   {
      SFtp::Packet *p=0;
      int r=SFtp::Glue_Unpack(data,(int)len,version,&p);
      *out=p;
      return r;
   }
   static void reply_free(lsc_reply *r) { delete (SFtp::Packet*)r; }
   static int reply_type(lsc_reply *r) { return ((SFtp::Packet*)r)->GetPacketType(); }
   static unsigned reply_id(lsc_reply *r) { return ((SFtp::Packet*)r)->GetID(); }
   static const char *reply_type_text(lsc_reply *r) { return ((SFtp::Packet*)r)->GetPacketTypeText(); }
   static unsigned version_number(lsc_reply *r) { return ((SFtp::Reply_VERSION*)r)->GetVersion(); }
   static int status_code(lsc_reply *r) { return ((SFtp::Reply_STATUS*)r)->GetCode(); }
   static const char *status_message(lsc_reply *r) { return ((SFtp::Reply_STATUS*)r)->GetMessage(); }
   static const char *status_code_text(lsc_reply *r) { return ((SFtp::Reply_STATUS*)r)->GetCodeText(); }
   static void handle(lsc_reply *r,const char **h,size_t *len)
   {
      const xstring &x=((SFtp::Reply_HANDLE*)r)->GetHandle();
      *h=x.get(); *len=x.length();
   }
   static int data(lsc_reply *r,const char **d,size_t *len)
   {
      SFtp::Reply_DATA *p=(SFtp::Reply_DATA*)r;
      int n; p->GetData(d,&n); *len=(size_t)n;
      return p->Eof();
   }
   static void attrs_reply(lsc_reply *r,lsc_attrs *out) { attrs_out(((SFtp::Reply_ATTRS*)r)->GetAttrs(),out); }
   static int name_count(lsc_reply *r) { return ((SFtp::Reply_NAME*)r)->GetCount(); }
   static int name_eof(lsc_reply *r) { return ((SFtp::Reply_NAME*)r)->Eof(); }

   static void name_entry(lsc_reply *r,int i,const char **name,size_t *name_len,const char **longname,size_t *longname_len,lsc_attrs *attrs)
   {
      const SFtp::NameAttrs *n=((SFtp::Reply_NAME*)r)->GetNameAttrs(i);
      *name=n->name.get(); *name_len=n->name.length();
      *longname=n->longname.get(); *longname_len=n->longname.length();
      attrs_out(&n->attrs,attrs);
   }


   static int unpack_file_attrs(const char *data,size_t len,int version,lsc_attrs *out,void **owner)
   {
      Buffer b; b.Put(data,(int)len);
      SFtp::FileAttrs *a=new SFtp::FileAttrs;
      int offset=0;
      int r=a->Unpack(&b,&offset,(int)len,version);
      attrs_out(a,out);
      *owner=a;
      return r;
   }
   static void file_attrs_free(void *owner) { delete (SFtp::FileAttrs*)owner; }
};

extern "C" {
void lsc_bytes_free(lsc_bytes b) { free(b.ptr); }
lsc_bytes lsc_pack_init(unsigned version) { return Glue::pack_init(version); }
lsc_bytes lsc_pack_string(unsigned id,int type,const char *s,size_t len) { return Glue::pack_string(id,type,s,len); }
lsc_bytes lsc_pack_stat(unsigned id,int type,const char *s,size_t len,unsigned flags,int version) { return Glue::pack_stat(id,type,s,len,flags,version); }
lsc_bytes lsc_pack_open(unsigned id,const char *path,unsigned pflags,unsigned desired_access,unsigned flags,const lsc_attrs *attrs,int version) { return Glue::pack_open(id,path,pflags,desired_access,flags,attrs,version); }
lsc_bytes lsc_pack_read(unsigned id,const char *h,size_t hlen,long long offset,unsigned len) { return Glue::pack_read(id,h,hlen,offset,len); }
lsc_bytes lsc_pack_write(unsigned id,const char *h,size_t hlen,long long offset,const char *data,unsigned len) { return Glue::pack_write(id,h,hlen,offset,data,len); }
lsc_bytes lsc_pack_attrs_request(unsigned id,int type,const char *s,size_t len,const lsc_attrs *attrs,int version) { return Glue::pack_attrs_request(id,type,s,len,attrs,version); }
lsc_bytes lsc_pack_rename(unsigned id,const char *from,const char *to,unsigned flags,int version) { return Glue::pack_rename(id,from,to,flags,version); }
lsc_bytes lsc_pack_symlink(unsigned id,const char *oldpath,const char *newpath) { return Glue::pack_symlink(id,oldpath,newpath); }
lsc_bytes lsc_pack_link(unsigned id,const char *existing,const char *new_link,int symbolic) { return Glue::pack_link(id,existing,new_link,symbolic); }
lsc_bytes lsc_pack_file_attrs(const lsc_attrs *attrs,int version) { return Glue::pack_file_attrs(attrs,version); }
int lsc_unpack(const char *data,size_t len,int version,lsc_reply **out) { return Glue::unpack(data,len,version,out); }
void lsc_reply_free(lsc_reply *r) { Glue::reply_free(r); }
int lsc_reply_type(lsc_reply *r) { return Glue::reply_type(r); }
unsigned lsc_reply_id(lsc_reply *r) { return Glue::reply_id(r); }
const char *lsc_reply_type_text(lsc_reply *r) { return Glue::reply_type_text(r); }
unsigned lsc_version_number(lsc_reply *r) { return Glue::version_number(r); }
int lsc_status_code(lsc_reply *r) { return Glue::status_code(r); }
const char *lsc_status_message(lsc_reply *r) { return Glue::status_message(r); }
const char *lsc_status_code_text(lsc_reply *r) { return Glue::status_code_text(r); }
void lsc_handle(lsc_reply *r,const char **h,size_t *len) { Glue::handle(r,h,len); }
int lsc_data(lsc_reply *r,const char **d,size_t *len) { return Glue::data(r,d,len); }
void lsc_attrs_reply(lsc_reply *r,lsc_attrs *out) { Glue::attrs_reply(r,out); }
int lsc_name_count(lsc_reply *r) { return Glue::name_count(r); }
int lsc_name_eof(lsc_reply *r) { return Glue::name_eof(r); }
void lsc_name_entry(lsc_reply *r,int i,const char **name,size_t *name_len,const char **longname,size_t *longname_len,lsc_attrs *attrs) { Glue::name_entry(r,i,name,name_len,longname,longname_len,attrs); }
int lsc_unpack_file_attrs(const char *data,size_t len,int version,lsc_attrs *out,void **owner) { return Glue::unpack_file_attrs(data,len,version,out,owner); }
void lsc_file_attrs_free(void *owner) { Glue::file_attrs_free(owner); }
}
