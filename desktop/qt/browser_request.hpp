#pragma once
#include <optional>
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
}
