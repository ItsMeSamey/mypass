#pragma once
#include <QApplication>
#include <QJsonObject>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QPalette>
#include <QSet>
#include <QColor>
#include <QtEndian>
#include <optional>
namespace mp {
struct BrowserListRequest {
  QString request,token;
  quint32 offset=0;
  static bool opaque(const QString &s,int n) {
    if(s.size()!=n)return false;
    bool any=false;for(QChar c:s){if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;any|=c!='0';}
    return any;
  }
  static std::optional<BrowserListRequest> parse(const QByteArray &frame){
    if(frame.size()>512)return {};
    QJsonParseError error;const auto value=QJsonDocument::fromJson(frame,&error).object();
    if(error.error!=QJsonParseError::NoError||value.size()!=5||value["v"]!=5||value["action"]!="vault-list"||
       !value["request"].isString()||!value["token"].isString()||!value["offset"].isDouble())return {};
    static const QRegularExpression uuid("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$");
    const auto request=value["request"].toString(),token=value["token"].toString();const auto offset=value["offset"].toInt(-1);
    if(!uuid.match(request).hasMatch()||offset<0||offset>12288||(offset==0?!token.isEmpty():!opaque(token,32)))return {};
    return BrowserListRequest{request,token,quint32(offset)};
  }
  QByteArray core()const{
    QByteArray bytes=token.isEmpty()?QByteArray(16,0):QByteArray::fromHex(token.toLatin1());
    bytes.resize(20);qToLittleEndian<quint32>(offset,bytes.data()+16);return bytes;
  }
};
inline QJsonObject browserAppearance(){
  const auto p=QApplication::palette();
  const auto get=[&](QPalette::ColorRole r){return p.color(QPalette::Active,r).name(QColor::HexRgb);};
  return {{"bg",get(QPalette::Window)},{"panel",get(QPalette::Base)},{"ink",get(QPalette::WindowText)},
          {"secondary",get(QPalette::PlaceholderText)},{"line",get(QPalette::Mid)},{"field",get(QPalette::AlternateBase)},
          {"accent",get(QPalette::Highlight)},{"on",get(QPalette::HighlightedText)},
          {"dark",p.color(QPalette::Window).lightness()<p.color(QPalette::WindowText).lightness()}};
}
inline bool browserListTheme(const QJsonValue &value){
  if(!value.isObject())return false;const auto o=value.toObject();
  if(o.size()!=9||!o["dark"].isBool())return false;
  static const QRegularExpression color("^#[0-9a-f]{6}$");
  for(auto key:{"bg","panel","ink","secondary","line","field","accent","on"})
    if(!o[key].isString()||!color.match(o[key].toString()).hasMatch())return false;
  return true;
}
inline bool browserListCore(const QJsonObject &o,const BrowserListRequest &r){
  if(o.size()!=5||o["status"]!="ready"||!o["token"].isString()||
     !BrowserListRequest::opaque(o["token"].toString(),32)||(!r.token.isEmpty()&&o["token"]!=r.token)||
     o["offset"].toInt(-1)!=int(r.offset)||!o["rows"].isArray()||o["rows"].toArray().size()>64)return false;
  const auto rows=o["rows"].toArray();
  if(!o["next"].isNull()&&(!o["next"].isDouble()||rows.isEmpty()||o["next"].toInt(-1)!=int(r.offset)+rows.size()||o["next"].toInt()>12288))return false;
  QSet<QString> refs;
  for(const auto &value:rows){
    if(!value.isObject())return false;const auto row=value.toObject();
    if(row.size()!=4||!row["reference"].isString()||!BrowserListRequest::opaque(row["reference"].toString(),64)||
      !row["title"].isString()||row["title"].toString().toUtf8().size()>512||
      !row["username"].isString()||row["username"].toString().toUtf8().size()>1024||
      !row["domain"].isString()||row["domain"].toString().toUtf8().size()>253)return false;
    const auto domain=row["domain"].toString();
    if(domain.contains('/')||domain.contains('?')||domain.contains('#')||domain.contains('@')||domain.contains(QChar::Null))return false;
    const auto ref=row["reference"].toString();if(refs.contains(ref))return false;refs.insert(ref);
  }
  return true;
}
inline QJsonObject browserListReply(const BrowserListRequest &r,QString status,const QByteArray *page=nullptr){
  QJsonObject o;
  if(page&&page->size()<=48*1024){
    QJsonParseError error;const auto parsed=QJsonDocument::fromJson(*page,&error).object();
    if(error.error==QJsonParseError::NoError&&browserListCore(parsed,r)){o=parsed;status="ready";}
  }
  if(o.isEmpty()){
    if(status=="ready")status="unavailable";
    o={{"status",status},{"token",""},{"offset",0},{"next",QJsonValue::Null},{"rows",QJsonArray{}}};
  }
  o.insert("v",5);o.insert("request",r.request);o.insert("theme",browserAppearance());return o;
}
inline bool browserListNativeReply(const QJsonObject &o,const BrowserListRequest &r){
  if(o.size()!=8||o["v"]!=5||o["request"]!=r.request||!browserListTheme(o["theme"]))return false;
  auto core=o;core.remove("v");core.remove("request");core.remove("theme");
  if(core["status"]=="ready")return browserListCore(core,r);
  return (core["status"]=="locked"||core["status"]=="busy"||core["status"]=="unavailable")&&
      core["token"]==""&&core["offset"]==0&&core["next"].isNull()&&core["rows"].isArray()&&core["rows"].toArray().isEmpty();
}
}
