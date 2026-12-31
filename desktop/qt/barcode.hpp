#pragma once
#include <algorithm>
#include <QActionGroup>
#include <QDialogButtonBox>
#include <QImage>
#include <QMenu>
#include <QToolButton>
#include <QLibrary>
#include <QPixmap>
#include <memory>
#include <zint.h>

namespace mp {
inline QString barcodeKind(const QString &body) {
  const int split=body.indexOf('\n');
  if (split<1 || split>8) return {};
  const auto kind=body.left(split);
  return kind=="CODE_128" || kind=="QR_CODE" || kind=="EAN_13" ? kind : QString{};
}

inline bool validBarcode(const QString &kind,const QString &value) {
  if (value.isEmpty() || value.size()>2000) return false;
  if (kind=="QR_CODE") return value.isValidUtf16() && value.toUtf8().size()<=2000;
  if (kind=="CODE_128") return value.size()<=80 && std::all_of(value.cbegin(),value.cend(),
      [](QChar c){return c.unicode()>=32 && c.unicode()<=126;});
  if (kind!="EAN_13" || value.size()!=13) return false;
  int sum=0;
  for (int i=0;i<13;++i) {
    const int digit=value.at(i).unicode()-'0';
    if (digit<0 || digit>9) return false;
    sum+=digit*(i%2 ? 3 : 1);
  }
  return sum%10==0;
}

inline QString inferBarcode(const QString &value) {
  if (validBarcode("EAN_13",value)) return "EAN_13";
  return validBarcode("CODE_128",value) && !value.contains("://") ? "CODE_128" : "QR_CODE";
}

inline QActionGroup *barcodeFormats(QDialogButtonBox &buttons,const QString &initial) {
  auto more=new QToolButton(&buttons);
  more->setObjectName("barcodeFormat");
  more->setText("⋯");
  more->setToolTip("Change barcode format");
  more->setAccessibleName(more->toolTip());
  more->setPopupMode(QToolButton::InstantPopup);
  auto menu=new QMenu(more);
  auto formats=new QActionGroup(menu);
  auto add=[&](const QString &name,const QString &kind) {
    auto action=menu->addAction(name);
    formats->addAction(action);
    action->setData(kind);
    action->setCheckable(true);
    action->setChecked(initial==kind);
  };
  add("Automatic",{}); add("QR code","QR_CODE"); add("Code 128","CODE_128"); add("EAN-13","EAN_13");
  more->setMenu(menu);
  buttons.addButton(more,QDialogButtonBox::ActionRole);
  return formats;
}

inline QString selectedBarcode(const QActionGroup &formats,const QString &value) {
  const auto action=formats.checkedAction();
  const auto kind=action ? action->data().toString() : QString{};
  return kind.isEmpty() ? inferBarcode(value) : kind;
}

inline QPixmap barcodePixmap(const QString &body, QSize size) {
  const auto kind=barcodeKind(body);
  if (kind.isEmpty() || body.size()>2010 || size.isEmpty()) return {};
  const auto value=body.mid(kind.size()+1);
  if (!validBarcode(kind,value)) return {};
  const auto data=value.toUtf8();
  const int type=kind=="CODE_128" ? BARCODE_CODE128 : kind=="QR_CODE" ? BARCODE_QRCODE : BARCODE_EAN13;
  static QLibrary lib("libzint.so.2.16");
  static auto create=reinterpret_cast<decltype(&ZBarcode_Create)>(lib.resolve("ZBarcode_Create"));
  static auto release=reinterpret_cast<decltype(&ZBarcode_Delete)>(lib.resolve("ZBarcode_Delete"));
  static auto encode=reinterpret_cast<decltype(&ZBarcode_Encode_and_Buffer)>(lib.resolve("ZBarcode_Encode_and_Buffer"));
  if (!create || !release || !encode) return {};
  std::unique_ptr<zint_symbol,decltype(release)> symbol(create(),release);
  if (!symbol) return {};
  symbol->symbology=type;
  symbol->input_mode=UNICODE_MODE;
  symbol->show_hrt=0;
  symbol->scale=2;
  symbol->output_options |= BARCODE_QUIET_ZONES;
  if (encode(symbol.get(),reinterpret_cast<const unsigned char*>(data.constData()),data.size(),0)>=ZINT_ERROR ||
      !symbol->bitmap) return {};
  QImage source(symbol->bitmap,symbol->bitmap_width,symbol->bitmap_height,
                3*symbol->bitmap_width,QImage::Format_RGB888);
  return QPixmap::fromImage(source.scaled(size,Qt::KeepAspectRatio,Qt::FastTransformation).copy());
}
}
