// Master input only. The ordinary QLineEdit model holds bullets, not the
// UTF-16 secret or undo history. Input events/clipboard are external sources.
#pragma once
#include "locked_memory.hpp"
#include <QApplication>
#include <QClipboard>
#include <QInputMethodEvent>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMouseEvent>
#include <QDropEvent>
#include <QDragEnterEvent>
#include <QStringView>
#include <memory>
namespace mp {
class LockedSecret final {
  secure::LockedMapping storage;
  QByteArray view;
public:
  LockedSecret()=default;LockedSecret(const LockedSecret&)=delete;LockedSecret&operator=(const LockedSecret&)=delete;
  ~LockedSecret(){view.clear();storage=secure::LockedMapping{};}
  bool allocate(size_t n){
    if(storage||!n||n>secure::MaxFrame)return false;
    storage=secure::LockedMapping::create(n);if(!storage)return false;
    view=QByteArray::fromRawData(reinterpret_cast<const char*>(storage.data()),qsizetype(n));return true;
  }
  uint8_t* writable(){return storage.data();}
  const QByteArray& bytes()const{return view;}
  int fd()const{return storage.fd();}
  void clear(){view.clear();storage=secure::LockedMapping{};}
};
class LockedPasswordEdit final:public QLineEdit{
  static constexpr qsizetype Limit=1024;
  secure::LockedMapping storage;
  qsizetype units=0;
  bool updating=false,invalid=false;
  char16_t* raw(){return reinterpret_cast<char16_t*>(storage.data());}
  const char16_t* raw()const{return reinterpret_cast<const char16_t*>(storage.data());}
  static bool high(char16_t c){return c>=0xd800&&c<=0xdbff;}
  static bool low(char16_t c){return c>=0xdc00&&c<=0xdfff;}
  qsizetype boundary(qsizetype at,bool right=false)const{
    at=qBound<qsizetype>(0,at,units);
    if(at>0&&at<units&&high(raw()[at-1])&&low(raw()[at]))return right?at+1:at-1;
    return at;
  }
  bool ensure(){if(!storage)storage=secure::LockedMapping::create(size_t(Limit)*sizeof(char16_t));return bool(storage);}
  void display(qsizetype cursor){
    updating=true;QLineEdit::setText(QString(units,QChar(0x2022)));QLineEdit::setCursorPosition(int(cursor));updating=false;
  }
  static bool valid(QStringView text){
    for(qsizetype i=0;i<text.size();++i){
      const auto c=text[i].unicode();
      if(c=='\r'||c=='\n'||low(c))return false;
      if(high(c)){if(i+1>=text.size()||!low(text[++i].unicode()))return false;}
    }return true;
  }
  bool edit(QStringView text,qsizetype first,qsizetype last){
    first=boundary(first);last=boundary(last,true);
    if(last<first||!valid(text)||text.size()>Limit-(units-(last-first))){invalid=true;return false;}
    const qsizetype next=units-(last-first)+text.size();
    if(next&&!ensure()){invalid=true;return false;}
    if(storage){
      auto* data=raw();
      std::memmove(data+first+text.size(),data+last,size_t(units-last)*sizeof(char16_t));
      if(!text.isEmpty())std::memcpy(data+first,text.data(),size_t(text.size())*sizeof(char16_t));
      if(next<units)explicit_bzero(data+next,size_t(units-next)*sizeof(char16_t));
    }
    units=next;invalid=false;display(first+text.size());
    if(!units)storage=secure::LockedMapping{};
    return true;
  }
  std::pair<qsizetype,qsizetype> selection()const{
    const auto first=selectionStart();
    return first<0?std::pair<qsizetype,qsizetype>{cursorPosition(),cursorPosition()}:
      std::pair<qsizetype,qsizetype>{first,first+selectionLength()};
  }
  void pasteSecret(QClipboard::Mode mode){
    auto text=QApplication::clipboard()->text(mode);auto [first,last]=selection();
    edit(QStringView(text),first,last);
    if(!text.isEmpty()&&text.isDetached())explicit_bzero(text.data(),size_t(text.size())*sizeof(QChar));
    text.clear();
  }
  qsizetype utf8Length()const{
    qsizetype bytes=0;
    for(qsizetype i=0;i<units;++i){uint32_t c=raw()[i];
      if(high(c)){if(i+1>=units||!low(raw()[i+1]))return -1;c=0x10000+((c-0xd800)<<10)+(raw()[++i]-0xdc00);}
      else if(low(c))return -1;
      bytes+=c<0x80?1:c<0x800?2:c<0x10000?3:4;
    }return bytes;
  }
protected:
  void keyPressEvent(QKeyEvent*e)override{
    if(e->matches(QKeySequence::Copy)||e->matches(QKeySequence::Cut)||e->matches(QKeySequence::Undo)||e->matches(QKeySequence::Redo)){e->accept();return;}
    if(e->matches(QKeySequence::Paste)){pasteSecret(QClipboard::Clipboard);e->accept();return;}
    if(e->key()==Qt::Key_Backspace||e->key()==Qt::Key_Delete){
      auto [first,last]=selection();
      if(first==last){
        if(e->key()==Qt::Key_Backspace&&first>0)first=boundary(first-1);
        else if(e->key()==Qt::Key_Delete&&last<units)last=boundary(last+1,true);
        if(e->modifiers()&Qt::ControlModifier){
          if(e->key()==Qt::Key_Backspace){while(first>0&&QChar(raw()[first-1]).isSpace())--first;while(first>0&&!QChar(raw()[first-1]).isSpace())--first;}
          else{while(last<units&&QChar(raw()[last]).isSpace())++last;while(last<units&&!QChar(raw()[last]).isSpace())++last;}
        }
      }
      edit({},first,last);e->accept();return;
    }
    const auto text=e->text();
    const bool navigation=e->key()==Qt::Key_Return||e->key()==Qt::Key_Enter||e->key()==Qt::Key_Tab||e->key()==Qt::Key_Backtab||e->key()==Qt::Key_Escape;
    if(!navigation&&!text.isEmpty()&&(!(e->modifiers()&(Qt::ControlModifier|Qt::MetaModifier))||
       ((e->modifiers()&Qt::ControlModifier)&&(e->modifiers()&Qt::AltModifier)))){
      auto [first,last]=selection();edit(QStringView(text),first,last);e->accept();return;
    }
    // Base handles only non-mutating navigation/selection, never actual text.
    if(navigation||e->matches(QKeySequence::SelectAll)||e->key()==Qt::Key_Left||e->key()==Qt::Key_Right||
       e->key()==Qt::Key_Home||e->key()==Qt::Key_End||e->key()==Qt::Key_Up||e->key()==Qt::Key_Down)
      QLineEdit::keyPressEvent(e);
    else e->ignore();
  }
  void inputMethodEvent(QInputMethodEvent*e)override{
    const auto commit=e->commitString();
    if(!commit.isEmpty()||e->replacementLength()){
      auto [first,last]=selection();
      if(e->replacementStart()||e->replacementLength()){
        first=cursorPosition()+e->replacementStart();last=first+e->replacementLength();
        if(first<0||last<first||last>units){invalid=true;e->accept();return;}
      }
      edit(QStringView(commit),first,last);
    }
    // Render real composition length only; the Qt model never gets preedit.
    QInputMethodEvent masked(QString(e->preeditString().size(),QChar(0x2022)),e->attributes());
    QLineEdit::inputMethodEvent(&masked);e->accept();
  }
  void mousePressEvent(QMouseEvent*e)override{if(e->button()==Qt::MiddleButton){e->accept();return;}QLineEdit::mousePressEvent(e);}
  void mouseReleaseEvent(QMouseEvent*e)override{
    if(e->button()==Qt::MiddleButton){if(QApplication::clipboard()->supportsSelection())pasteSecret(QClipboard::Selection);e->accept();return;}
    QLineEdit::mouseReleaseEvent(e);
  }
  void dragEnterEvent(QDragEnterEvent*e)override{e->ignore();}
  void dropEvent(QDropEvent*e)override{e->ignore();}
public:
  LockedPasswordEdit(){
    setEchoMode(QLineEdit::Password);setDragEnabled(false);setAcceptDrops(false);setContextMenuPolicy(Qt::NoContextMenu);setMaxLength(Limit);
    setInputMethodHints(Qt::ImhHiddenText|Qt::ImhNoPredictiveText|Qt::ImhSensitiveData);
    // Fail closed if an unexpected programmatic/accessibility mutation
    // tries to put real text in the ordinary model. Product never does so.
    connect(this,&QLineEdit::textChanged,this,[this](const QString&v){
      if(!updating&&v!=QString(units,QChar(0x2022))){clearSecret();invalid=true;}
    });
  }
  ~LockedPasswordEdit()override{clearSecret();}
  bool secretEmpty()const{return units==0;}
  bool secretValid()const{return !invalid;}
  void clearSecret(){storage=secure::LockedMapping{};units=0;invalid=false;display(0);}
  bool sameSecret(const LockedPasswordEdit&other)const{
    if(invalid||other.invalid||units!=other.units)return false;
    uint16_t different=0;for(qsizetype i=0;i<units;++i)different|=uint16_t(raw()[i]^other.raw()[i]);return different==0;
  }
  std::shared_ptr<LockedSecret> takeSecret(){
    const auto count=utf8Length();
    if(invalid||count<=0||count>1024){clearSecret();return {};}
    auto out=std::make_shared<LockedSecret>();if(!out->allocate(size_t(count))){clearSecret();return {};}
    auto*q=out->writable();
    for(qsizetype i=0;i<units;++i){uint32_t c=raw()[i];if(high(c))c=0x10000+((c-0xd800)<<10)+(raw()[++i]-0xdc00);
      if(c<0x80)*q++=uint8_t(c);
      else if(c<0x800){*q++=uint8_t(0xc0|(c>>6));*q++=uint8_t(0x80|(c&63));}
      else if(c<0x10000){*q++=uint8_t(0xe0|(c>>12));*q++=uint8_t(0x80|((c>>6)&63));*q++=uint8_t(0x80|(c&63));}
      else{*q++=uint8_t(0xf0|(c>>18));*q++=uint8_t(0x80|((c>>12)&63));*q++=uint8_t(0x80|((c>>6)&63));*q++=uint8_t(0x80|(c&63));}
    }
    clearSecret();return out;
  }
#ifdef MYPASS_TEST_HARNESS
  bool fixtureSet(QStringView value){clearSecret();return edit(value,0,0);}
  bool fixtureEquals(QStringView value)const{return !invalid&&value.size()==units&&(!units||!std::memcmp(raw(),value.data(),size_t(units)*sizeof(char16_t)));}
#endif
};
#ifdef MYPASS_TEST_HARNESS
inline bool fixtureSetMaster(QLineEdit*field,const QString& text){auto*locked=dynamic_cast<LockedPasswordEdit*>(field);return locked&&locked->fixtureSet(text);}
inline bool fixtureMasterEquals(QLineEdit*field,const QString& text){auto*locked=dynamic_cast<LockedPasswordEdit*>(field);return locked&&locked->fixtureEquals(text);}
inline void fixtureClearMaster(QLineEdit*field){if(auto*locked=dynamic_cast<LockedPasswordEdit*>(field))locked->clearSecret();}
#endif
}
