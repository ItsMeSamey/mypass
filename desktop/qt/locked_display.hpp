// Deliberate reveal only: no plaintext in QLabel's ordinary text model.
// The running Qt renderer/compositor may transiently shape visible glyphs;
// this is not a claim about external display/clipboard capture.
#pragma once
#include "locked_memory.hpp"
#include <QLabel>
#include <QPainter>
#include <QPaintEvent>
#include <QStringView>
namespace mp {
class LockedDisplay final:public QLabel{
  secure::LockedMapping textStorage;
  qsizetype units=0;
  QString view()const{return units?QString::fromRawData(reinterpret_cast<const QChar*>(textStorage.data()),units):QString{};}
  int flags()const{return int(alignment())|(wordWrap()?Qt::TextWordWrap:0)|Qt::TextExpandTabs;}
public:
  explicit LockedDisplay(const QString&text={}):QLabel(text){}
  ~LockedDisplay()override{clearSecret();}
  bool setSecret(QStringView text){
    clearSecret();
    if(text.isEmpty()||size_t(text.size())>secure::MaxFrame/sizeof(QChar))return false;
    textStorage=secure::LockedMapping::create(size_t(text.size())*sizeof(QChar));if(!textStorage)return false;
    memcpy(textStorage.data(),text.data(),size_t(text.size())*sizeof(QChar));units=text.size();
    QLabel::clear();updateGeometry();update();return true;
  }
  void clearSecret(){
    textStorage=secure::LockedMapping{};units=0;QLabel::clear();updateGeometry();update();
  }
  QSize sizeHint()const override{
    if(!units)return QLabel::sizeHint();
    const auto bounds=fontMetrics().boundingRect(QRect(0,0,4096,4096),flags(),view());
    const auto margins=contentsMargins();
    return QSize(bounds.width()+margins.left()+margins.right()+2*margin(),bounds.height()+margins.top()+margins.bottom()+2*margin());
  }
  QSize minimumSizeHint()const override{return units?QSize(0,fontMetrics().height()+2*margin()):QLabel::minimumSizeHint();}
  bool hasHeightForWidth()const override{return units?wordWrap():QLabel::hasHeightForWidth();}
  int heightForWidth(int w)const override{
    if(!units)return QLabel::heightForWidth(w);
    const auto margins=contentsMargins();const auto width=qMax(1,w-margins.left()-margins.right()-2*margin());
    return fontMetrics().boundingRect(QRect(0,0,width,4096),flags(),view()).height()+margins.top()+margins.bottom()+2*margin();
  }
protected:
  void paintEvent(QPaintEvent*e)override{
    if(!units){QLabel::paintEvent(e);return;}
    QFrame::paintEvent(e);QPainter p(this);p.setFont(font());p.setPen(palette().color(foregroundRole()));
    const auto rect=contentsRect().adjusted(margin(),margin(),-margin(),-margin());
    p.drawText(rect,flags(),view());
  }
#ifdef MYPASS_TEST_HARNESS
public:
  QString fixtureSecret()const{return QString(view());}
#endif
};
inline bool revealLocked(QLabel*label,const QString&text){auto*locked=dynamic_cast<LockedDisplay*>(label);return locked&&locked->setSecret(text);}
inline void clearLocked(QLabel*label,const QString&mask={}){
  if(auto*locked=dynamic_cast<LockedDisplay*>(label)){locked->clearSecret();if(!mask.isEmpty())locked->QLabel::setText(mask);}
}
#ifdef MYPASS_TEST_HARNESS
inline QString fixtureDisplay(QLabel*label){
  auto*locked=dynamic_cast<LockedDisplay*>(label);if(!locked)return label?label->text():QString{};
  const auto secret=locked->fixtureSecret();return secret.isEmpty()?locked->text():secret;
}
#endif
}
