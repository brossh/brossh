


   struct Glue_LSTAT : public Request_STAT
   {
      Glue_LSTAT(const char *p,unsigned f,int pv) : Request_STAT(p,f,pv) { type=SSH_FXP_LSTAT; }
   };
   friend struct Glue;
   static Buffer *Glue_Finish(Packet *p,unsigned id);
   static int Glue_Unpack(const char *data,int len,int version,Packet **out);
