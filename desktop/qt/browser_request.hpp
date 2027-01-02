#pragma once
#include <optional>
#include <algorithm>
#include <QtCore>

namespace mp {
// Never infer a transport from a host, or broaden a match to sibling domains.
inline bool browserOrigin(const QString &origin) {
  static const QRegularExpression dns(
      R"(^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$)");
  return origin.size() <= 261 && dns.match(origin).hasMatch() &&
         QUrl(origin,QUrl::StrictMode).toEncoded() == origin.toLatin1();
}
inline bool websiteMatches(const QString &stored, const QString &origin) {
  if (!browserOrigin(origin) || stored.contains('\\') || stored != stored.trimmed()) return false;
  const QUrl url(stored, QUrl::StrictMode);
  return url.isValid() && url.scheme()=="https" && url.port(443)==443 &&
         !url.authority().contains('@') && url.host(QUrl::EncodeUnicode)==origin.mid(8);
}
struct BrowserRequest {
  QString origin, id;
  static std::optional<BrowserRequest> parse(const QByteArray &line) {
    if (line.size()>1024) return {};
    const auto obj=QJsonDocument::fromJson(line).object();
    BrowserRequest r{obj["origin"].toString(),obj["request"].toString()};
    static const QRegularExpression uuid(
        R"(^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$)");
    if (obj.size()!=3 || obj["v"].toInt()!=1 || r.id.size()!=36 ||
        !uuid.match(r.id).hasMatch() || !browserOrigin(r.origin)) return {};
    return r;
  }
};
// The extension supplies an exact committed top-frame document URL, never
// a page request parameter. It is local-only and not echoed in the reply.
struct BrowserFillRequest {
  QString origin,id,document;
  static std::optional<BrowserFillRequest> parse(const QByteArray &line){
    if(line.size()>16384)return {};
    QJsonParseError err;auto object=QJsonDocument::fromJson(line,&err).object();
    if(err.error!=QJsonParseError::NoError||object.size()!=4||object["v"].toInt()!=3||!object["documentUrl"].isString())return {};
    const auto full=object.take("documentUrl").toString();object["v"]=1;
    auto basic=BrowserRequest::parse(QJsonDocument(object).toJson(QJsonDocument::Compact));
    const QUrl url(full,QUrl::StrictMode);
    if(!basic||full.size()>8192||!url.isValid()||url.scheme()!="https"||
       !url.userInfo().isEmpty()||url.port(443)!=443||url.host(QUrl::EncodeUnicode)!=basic->origin.mid(8)||
       std::any_of(full.begin(),full.end(),[](QChar c){return c.isSpace()||c.category()==QChar::Other_Control;})||full.contains('\\'))return {};
    return BrowserFillRequest{basic->origin,basic->id,full};
  }
  QByteArray coreJson()const{return QJsonDocument(QJsonObject{{"origin",origin},{"documentUrl",document},
    {"username",true},{"password",true}}).toJson(QJsonDocument::Compact);}
};
inline std::optional<QByteArray> passkeyBase64(const QString &text,int low,int high) {
  if(text.size()>high*2||text.toLatin1()!=text.toUtf8())return {};
  const auto decoded=QByteArray::fromBase64Encoding(text.toLatin1(),QByteArray::Base64UrlEncoding|QByteArray::AbortOnBase64DecodingErrors);
  if(!decoded||decoded.decoded.size()<low||decoded.decoded.size()>high||
     decoded.decoded.toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals)!=text.toLatin1())return {};
  return decoded.decoded;
}
struct BrowserPasskeyRequest {
  QString origin,rpId,challenge,id;
  QJsonArray allow;
  bool create=false;
  QString userHandle{},username{};
  QByteArray coreJson() const {
    QJsonObject data{{"origin",origin},{"rpId",rpId},{"challenge",challenge}};
    if(create){
      data.insert("excludeCredentialIds",allow);
      data.insert("userHandle",userHandle);
      data.insert("username",username);
    }else data.insert("allowCredentialIds",allow);
    return QJsonDocument(data).toJson(QJsonDocument::Compact);
  }
  bool validHandle(const QJsonObject &obj) const {
    const auto value=obj["userHandle"];
    if(!value.isString())return false;
    const bool listed=allow.contains(obj["credentialId"]);
    if(!allow.isEmpty()&&!listed)return false;
    return value.toString().isEmpty()?listed:passkeyBase64(value.toString(),1,64).has_value();
  }
  static std::optional<BrowserPasskeyRequest> parse(const QByteArray &line) {
    if(line.size()>65536)return {};
    QJsonParseError err;const auto doc=QJsonDocument::fromJson(line,&err);const auto obj=doc.object();
    const bool create=obj.contains("excludeCredentialIds");
    const auto ids=obj[create?"excludeCredentialIds":"allowCredentialIds"];
    if(err.error!=QJsonParseError::NoError||obj.size()!=(create?8:6)||obj["v"].toInt()!=2||
       !obj["origin"].isString()||!obj["rpId"].isString()||!obj["challenge"].isString()||
       !obj["request"].isString()||!ids.isArray())return {};
    BrowserPasskeyRequest r{obj["origin"].toString(),obj["rpId"].toString(),obj["challenge"].toString(),
      obj["request"].toString(),ids.toArray(),create,obj["userHandle"].toString(),obj["username"].toString()};
    if(create&&(!passkeyBase64(r.userHandle,1,64)||r.username.trimmed().isEmpty()||
       !r.username.isValidUtf16()||r.username.toUtf8().size()>1024||
       std::any_of(r.username.cbegin(),r.username.cend(),[](QChar c){return c.category()==QChar::Other_Control;})))return {};
    static const QRegularExpression uuid(R"(^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$)");
    static const QRegularExpression dns(R"(^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$)");
    const QUrl origin(r.origin,QUrl::StrictMode);
    const auto host=origin.host(QUrl::EncodeUnicode);
    if(r.id.size()!=36||!uuid.match(r.id).hasMatch()||r.origin.size()>300||r.rpId.size()>253||
       !origin.isValid()||origin.scheme()!="https"||origin.toEncoded()!=r.origin.toLatin1()||
       !origin.path().isEmpty()||!origin.userInfo().isEmpty()||origin.hasQuery()||origin.hasFragment()||
       !dns.match(host).hasMatch()||!dns.match(r.rpId).hasMatch()||
       !(host==r.rpId||host.endsWith("."+r.rpId))||
       !passkeyBase64(r.challenge,16,1024)||r.allow.size()>128)return {};
    QSet<QString> seen;
    for(const auto &v:r.allow){
      if(!v.isString()||!passkeyBase64(v.toString(),1,1023)||seen.contains(v.toString()))return {};
      seen.insert(v.toString());
    }
    // Core independently validates registrable RP suffix via maintained PSL.
    return r;
  }
};
inline bool validPasskeyClient(const BrowserPasskeyRequest &request,const QByteArray &client) {
  QJsonParseError err;const auto data=QJsonDocument::fromJson(client,&err).object();
  return err.error==QJsonParseError::NoError&&data.size()==4&&data["type"]==(request.create?"webauthn.create":"webauthn.get")&&
    data["origin"]==request.origin&&data["challenge"]==request.challenge&&data["crossOrigin"].isBool()&&!data["crossOrigin"].toBool();
}
inline bool validPasskeyAssertion(const BrowserPasskeyRequest &request,const QJsonObject &obj) {
  if(request.create||obj.size()!=5)return false;
  const auto id=passkeyBase64(obj["credentialId"].toString(),1,1023);
  const auto auth=passkeyBase64(obj["authenticatorData"].toString(),37,37);
  const auto signature=passkeyBase64(obj["signature"].toString(),1,80);
  const auto client=passkeyBase64(obj["clientDataJSON"].toString(),1,4096);
  if(!id||!request.validHandle(obj)||!auth||!signature||!client)return false;
  if(auth->left(32)!=QCryptographicHash::hash(request.rpId.toUtf8(),QCryptographicHash::Sha256)||
     (quint8(auth->at(32))!=0x0d&&quint8(auth->at(32))!=0x1d)||auth->mid(33)!=QByteArray(4,0))return false;
  return validPasskeyClient(request,*client);
}
inline bool validPasskeyRegistration(const BrowserPasskeyRequest &request,const QJsonObject &obj) {
  if(!request.create||obj.size()!=5||request.allow.contains(obj["credentialId"]))return false;
  const auto id=passkeyBase64(obj["credentialId"].toString(),32,32);
  const auto auth=passkeyBase64(obj["authenticatorData"].toString(),164,164);
  const auto client=passkeyBase64(obj["clientDataJSON"].toString(),1,4096);
  const auto spki=passkeyBase64(obj["publicKey"].toString(),91,91);
  const auto attestation=passkeyBase64(obj["attestationObject"].toString(),194,194);
  if(!id||!auth||!client||!spki||!attestation||!validPasskeyClient(request,*client))return false;
  // The actor emits a fixed ES256 profile. Check the same public point and
  // credential in the COSE key, SPKI and none-attestation envelope.
  static const auto prefix=QByteArray::fromHex("3059301306072a8648ce3d020106082a8648ce3d03010703420004");
  if(!spki->startsWith(prefix))return false;
  const auto cose=QByteArray::fromHex("a5010203262001215820")+spki->mid(27,32)+QByteArray::fromHex("225820")+spki->right(32);
  const auto expected=QCryptographicHash::hash(request.rpId.toUtf8(),QCryptographicHash::Sha256)+
    char(0x4d)+QByteArray(20,0)+QByteArray::fromHex("0020")+*id+cose;
  return *auth==expected&&*attestation==QByteArray::fromHex("a363666d74646e6f6e656761747453746d74a068617574684461746158a4")+expected;
}
inline bool validPasskeyResult(const BrowserPasskeyRequest &request,const QJsonObject &obj) {
  return request.create?validPasskeyRegistration(request,obj):validPasskeyAssertion(request,obj);
}
} // namespace mp
