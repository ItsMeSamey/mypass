#pragma once
#include <QDir>
#include <QFileInfo>
#include <QJsonObject>
#include <QLockFile>
#include <QRandomGenerator>
#include <QSettings>
#include <optional>
namespace mp {
struct GeneratorSettings {
  int length=24, classes=15;
  bool avoid=false;
  bool valid() const { return length>=12&&length<=64&&classes>=1&&classes<=15; }
  QJsonObject json() const {return {{"length",length},{"classes",classes},{"avoid",avoid}};}
  static std::optional<GeneratorSettings> parse(const QJsonObject &o){
    if(o.size()!=3||!o["length"].isDouble()||!o["classes"].isDouble()||!o["avoid"].isBool())return {};
    GeneratorSettings x{o["length"].toInt(-1),o["classes"].toInt(-1),o["avoid"].toBool()};
    if(!x.valid())return {};return x;
  }
};
// One canonical per-user non-secret setting. The dedicated lock serializes
// read/modify/write across standalone native host and existing desktop GUI.
inline std::optional<GeneratorSettings> generatorSettings(QString field={},QJsonValue value={}){
  QSettings settings("ItsMeSamey","MyPass");
  settings.setFallbacksEnabled(false);
  if(!QDir().mkpath(QFileInfo(settings.fileName()).absolutePath()))return {};
  QLockFile lock(settings.fileName()+".generator.lock");
  if(!lock.tryLock(100))return {};
  settings.sync();if(settings.status()!=QSettings::NoError)return {};
  const auto key=QStringLiteral("generator/options");
  GeneratorSettings x;
  if(settings.contains(key)){
    auto p=GeneratorSettings::parse(QJsonObject::fromVariantMap(settings.value(key).toMap()));if(!p)return {};x=*p;
  }
  if(field.isEmpty())return x;
  auto object=x.json();
  if(field=="length"||field=="avoid")object[field]=value;
  else if(field.startsWith("class")&&field.size()==6&&field.back()>='0'&&field.back()<='3'&&value.isBool()){
    const int bit=1<<(field.back().unicode()-'0');
    object["classes"]=value.toBool()?(x.classes|bit):(x.classes&~bit);
  }else return {};
  auto next=GeneratorSettings::parse(object);if(!next)return {};
  settings.setValue(key,next->json().toVariantMap());settings.sync();
  if(settings.status()!=QSettings::NoError)return {};
  auto checked=GeneratorSettings::parse(QJsonObject::fromVariantMap(settings.value(key).toMap()));
  return checked&&checked->json()==next->json()?checked:std::nullopt;
}
inline QString generatePassword(const GeneratorSettings &x){
  if(!x.valid())return {};
  const QStringList all{"abcdefghijklmnopqrstuvwxyz","ABCDEFGHIJKLMNOPQRSTUVWXYZ","0123456789","!@#$%^&*()-_=+?"};
  QString alphabet;QStringList groups;
  for(int i=0;i<4;++i)if(x.classes&(1<<i)){
    auto group=all[i];if(x.avoid)for(QChar c:QStringLiteral("01IlO"))group.remove(c);
    groups.append(group);alphabet+=group;
  }
  for(;;){QString value;value.reserve(x.length);
    for(int i=0;i<x.length;++i)value+=alphabet[QRandomGenerator::system()->bounded(int(alphabet.size()))];
    bool complete=true;for(const auto &group:groups){bool found=false;for(QChar c:value)if(group.contains(c)){found=true;break;}if(!found){complete=false;break;}}
    if(complete)return value;
  }
}
}
