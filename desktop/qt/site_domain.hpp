#pragma once
#include <QString>
#include <libpsl.h>

namespace mp::site_domain {
// Shared, maintained system PSL for both display grouping and favicon
// canonical same-site aliases. This does not authorize credential filling.
inline QString registrable(const QString &host) {
  const auto encoded=host.toLatin1();
  if(host.isEmpty() || QString::fromLatin1(encoded)!=host || encoded.contains('\0'))return {};
  const auto *psl=psl_builtin();
  const char *name=psl ? psl_registrable_domain(psl,encoded.constData()) : nullptr;
  return name ? QString::fromLatin1(name) : QString{};
}
}
