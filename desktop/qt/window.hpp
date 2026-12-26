#pragma once
#include "vault_dir.hpp"
#include <QtWidgets>
#include <memory>
#if __has_include(<smallthingz/sharp_style.hpp>)
#include <smallthingz/sharp_style.hpp>
#define MP_SHARED_STYLE
#endif
namespace mp {
inline QByteArray note(const QString &title, const QString &body) {
  return QJsonDocument(
             QJsonObject{{"secure_note",
                          QJsonObject{{"title", title}, {"body", body}}}})
      .toJson(QJsonDocument::Compact);
}
inline bool receiptMatches(const PendingWrite &w, const Answer &a) {
  const auto &b = a.payload.bytes;
  if (w.id == Id{} || a.queried != w.id || a.status != MYPASS_OK)
    return false;
  if (w.op == MYPASS_CREATE)
    return b.isEmpty();
  return b.size() == 49 && readId(b.constData()) == w.id &&
         quint8(b[48]) <= 1 && readId(b.constData() + 16) != Id{} &&
         readId(b.constData() + 32) != Id{} &&
         (w.target == Id{} || readId(b.constData() + 16) == w.target);
}
class Window final : public QWidget {
  QThread thread;
  QObject *worker = new QObject;
  Session core;
  std::unique_ptr<VaultDir> directory;
  const QByteArray path;
  Id expectedOrigin{}; // worker only
  bool unsafe = false, recoveryOnly = false, requiresUnlock = false;
  QTimer idle;
  std::atomic_bool stop{false};
  quint64 generation = 0;
  bool active = false, busy = false, created = false, opened = false,
       failed = false;
  // The immutable path and the original operation ID identify the recovery
  // destination. No pending request bytes or credentials are retained.
  Id uncertain{}, target{};
  int uncertainOp = 0;
  bool recovering() const { return uncertain != Id{}; }
  void remember(int op, const Answer &a) {
    if (recovering() || a.durable == Id{} || a.definitelyNotCommitted)
      return;
    if (a.status != MYPASS_UNCERTAIN && a.status != MYPASS_IO &&
        a.status != MYPASS_CONFLICT && a.status != MYPASS_TOO_LATE)
      return;
    uncertain = a.durable;
    target = a.target;
    uncertainOp = op;
    if (op == MYPASS_CREATE)
      requiresUnlock = true;
  }
  QList<Row> rows;
  QLineEdit password, confirmation, search;
  QLabel status;
  QPushButton enter{"&Create vault"}, lock{"&Lock"}, add{"&New note…"},
      edit{"&Edit note…"}, move{"Move to &Trash"}, resolve{"Check receipt"};
  QTabBar tabs;
  QTreeWidget tree;
  QPointer<QDialog> editor;
  int index() const {
    auto item = tree.currentItem();
    return item && !item->isHidden() ? item->data(0, Qt::UserRole).toInt() : -1;
  }
  void controls() {
    const bool authenticated = active && !busy && !failed;
    const bool ready = authenticated && !recovering();
    const bool gate = !active && !recoveryOnly && !unsafe;
    const bool trash = tabs.currentIndex() == 1;
    const int i = index();
    const bool selected = i >= 0 && i < rows.size() && !rows.at(i).conflict;
    password.setVisible(gate);
    confirmation.setVisible(gate && directory && !created && !requiresUnlock);
    confirmation.setEnabled(gate && !busy && !failed);
    enter.setVisible(gate);
    enter.setEnabled(gate && !busy && !failed);
    password.setEnabled(gate && !busy && !failed);
    enter.setText((created || requiresUnlock) ? "&Unlock vault"
                                              : "&Create vault");
    lock.setEnabled((active || recoveryOnly) && !stop.load());
    tabs.setEnabled(ready);
    tree.setEnabled(ready);
    search.setEnabled(ready);
    add.setEnabled(ready && !trash);
    edit.setEnabled(ready && !trash && selected);
    move.setText(trash ? "&Restore" : "&Move to Trash");
    move.setEnabled(ready && selected);
    resolve.setVisible(recoveryOnly && recovering());
    resolve.setEnabled(recoveryOnly && !busy && !failed && recovering());
    if (switchState)
      switchState(canSwitch());
  }
  void filter() {
    int visible = 0;
    for (int i = 0; i < tree.topLevelItemCount(); ++i) {
      auto *it = tree.topLevelItem(i);
      it->setHidden(!it->text(0).contains(search.text(), Qt::CaseInsensitive));
      if (!it->isHidden())
        ++visible;
    }
    if (active && !busy && !recovering()) {
      if (rows.isEmpty())
        status.setText(tabs.currentIndex() ? "Trash is empty."
                                           : "This vault is empty.");
      else if (!visible)
        status.setText("No matching entry IDs.");
      else
        status.setText(
            QString("%1 entries · Titles stay hidden until you open a note.")
                .arg(visible));
    }
    controls();
  }
  void showRows() {
    tree.clear();
    for (int i = 0; i < rows.size(); ++i) {
      const auto &r = rows.at(i);
      auto hex = reference(r.ref).left(16).toHex();
      auto *item = new QTreeWidgetItem(
          &tree, {QString::fromLatin1(hex), r.conflict  ? "Conflict"
                                            : r.trashed ? "Trash"
                                                        : "Live"});
      item->setData(0, Qt::UserRole, i);
    }
    tree.header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree.header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    tree.header()->setStretchLastSection(false);
    filter();
  }
  void reload() {
    tree.clear();
    rows.clear();
    search.clear();
    request(tabs.currentIndex() == 1 ? MYPASS_TRASH : MYPASS_LIVE);
  }
  void seal() {
    if (active || recoveryOnly || busy)
      retire();
  }
  // This path also handles a failed promotion, when active was never true.
  void retire(bool afterFailure = false, bool missing = false) {
    if (stop.exchange(true))
      return;
    ++generation;
    active = false;
    recoveryOnly = false;
    idle.stop();
    busy = true;
    controls();
    if (editor)
      editor->reject();
    tree.clear();
    rows.clear();
    search.clear();
    password.setText({});
    confirmation.setText({});
    status.setText("Locking…");
    QMetaObject::invokeMethod(
        worker,
        [this, afterFailure, missing] {
          // A successful lock preserves Worker.bound. Never shed it merely
          // because the UI was locked. Only a failed barrier retires a client.
          int closed = MYPASS_OK;
          if (opened && core.lock() != MYPASS_OK) {
            closed = core.close();
            opened = false;
          }
          QMetaObject::invokeMethod(
              this,
              [this, closed, afterFailure, missing] {
                busy = false;
                failed = closed != MYPASS_OK;
                stop = false;
                if (failed)
                  status.setText("Shutdown unconfirmed. Quit MyPass.");
                else if (missing)
                  status.setText("Receipt or vault missing. Writes remain "
                                 "blocked. Restore the original vault before "
                                 "retrying verification.");
                else if (recovering())
                  status.setText("Locked. Unlock this vault to check the "
                                 "pending receipt.");
                else if (afterFailure)
                  status.setText("Request failed. Vault locked.");
                else
                  status.setText("Locked");
                controls();
              },
              Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
  }
  void editNote(bool fresh, QString title = {}, QString body = {}) {
    if (!active || recovering() || busy || (!fresh && index() < 0))
      return;
    const int selected = index();
    const auto epoch = generation;
    QDialog dialog(this);
    editor = &dialog;
    dialog.setWindowTitle(fresh ? "New secure note" : "Edit secure note");
    QFormLayout layout(&dialog);
    QLineEdit name(title);
    name.setMaxLength(128);
    name.setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
    QPlainTextEdit text;
    text.setUndoRedoEnabled(false);
    text.setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
    text.setPlainText(body);
    layout.addRow("&Title", &name);
    layout.addRow("&Body", &text);
    QDialogButtonBox buttons(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    layout.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QShortcut lockEditor(QKeySequence("Ctrl+L"), &dialog);
    connect(&lockEditor, &QShortcut::activated, this, [this] { seal(); });
    QTimer::singleShot(30000, &dialog, &QDialog::reject);
    dialog.resize(420, 300);
    bool ok = dialog.exec() == QDialog::Accepted;
    editor = nullptr;
    if (!ok || !active || epoch != generation || selected != index())
      return;
    if (name.text().trimmed().isEmpty()) {
      status.setText("A title is required.");
      return;
    }
    if (!fresh && title == name.text() && body == text.toPlainText())
      return;
    auto data = note(name.text(), text.toPlainText());
    if (!fresh)
      data.prepend(reference(rows.at(selected).ref));
    request(fresh ? MYPASS_INSERT : MYPASS_REPLACE, std::move(data));
  }
  void receive(int op, Answer &a) {
    // Never transiently re-enable the previous session on an error.
    if (a.status != MYPASS_OK && a.status != MYPASS_COMMITTED) {
      if (op == MYPASS_CREATE && directory &&
          directory->inspect() != Presence::Absent)
        requiresUnlock = true;
      remember(op, a);
      wipe(a.payload.bytes);
      retire(true, a.status == MYPASS_MISSING);
      return;
    }
    if (mypass_local_v2_now_ms() >= a.deadline) {
      wipe(a.payload.bytes);
      if (op == MYPASS_CREATE)
        requiresUnlock = true;
      retire(true);
      return;
    }
    busy = false;
    const auto &b = a.payload.bytes;
    switch (op) {
    case MYPASS_CREATE:
    case MYPASS_UNLOCK:
      requiresUnlock = true;
      idle.start();
      {
        QSignalBlocker block(&tabs);
        tabs.setCurrentIndex(0);
      }
      if (recovering()) {
        recoveryOnly = true;
        status.setText("Check the pending receipt before accessing entries.");
        controls();
        return;
      }
      active = created = true;
      reload();
      return;
    case MYPASS_LIVE:
    case MYPASS_TRASH:
      if (!parseList(b, op == MYPASS_TRASH, rows)) {
        retire(true);
        return;
      }
      showRows();
      return;
    case MYPASS_READ_LOCAL: {
      controls();
      auto value =
          QJsonDocument::fromJson(b).object().value("secure_note").toObject();
      if (!value.value("title").isString() || !value.value("body").isString()) {
        status.setText("Only secure notes can be edited here.");
        return;
      }
      auto name = value.value("title").toString();
      auto body = value.value("body").toString();
      wipe(a.payload.bytes);
      editNote(false, name, body);
      return;
    }
    case MYPASS_RECONCILE:
      if (!recoveryOnly ||
          !receiptMatches({uncertainOp, uncertain, target}, a)) {
        controls();
        status.setText("No confirmed receipt. Do not retry automatically.");
        return;
      }
      recoveryOnly = false;
      active = created = true;
      uncertain = {};
      target = {};
      uncertainOp = 0;
      break;
    default:
      break;
    }
    reload();
  }
  void request(int op, QByteArray data = {}) {
    const bool permitted =
        recoveryOnly
            ? op == MYPASS_RECONCILE && recovering() && data.size() == 16 &&
                  readId(data.constData()) == uncertain
        : !active ? op == ((created || requiresUnlock) ? MYPASS_UNLOCK
                                                       : MYPASS_CREATE)
                  : !recovering() && op != MYPASS_UNLOCK &&
                        op != MYPASS_CREATE && op != MYPASS_RECONCILE;
    if (!permitted || busy || failed || unsafe || stop) {
      wipe(data);
      return;
    }
    busy = true;
    controls();
    status.setText("Working…");
    auto input = std::make_shared<Buffer>();
    input->bytes = std::move(data);
    auto epoch = generation;
    const PendingWrite prior{uncertainOp, uncertain, target};
    QMetaObject::invokeMethod(
        worker,
        [this, input, op, epoch, prior] {
          auto result = std::make_shared<Answer>();
          PendingWrite pending = prior;
          *result = perform(op, input->bytes, pending);
          wipe(input->bytes);
          QMetaObject::invokeMethod(
              this,
              [this, result, op, epoch, pending] {
                if (generation != epoch) {
                  // Only the single job being retired can contribute a receipt.
                  if (stop && generation == epoch + 1) {
                    if (op == MYPASS_CREATE &&
                        result->status == MYPASS_COMMITTED)
                      requiresUnlock = true;
                    remember(op, *result);
                  }
                  wipe(result->payload.bytes);
                  return;
                }
                if (pending.id != Id{} && !recovering()) {
                  uncertain = pending.id;
                  target = pending.target;
                  uncertainOp = pending.op;
                  if (pending.op == MYPASS_CREATE)
                    requiresUnlock = true;
                }
                receive(op, *result);
              },
              Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
  }

  // Worker thread. The creation receipt is the identity anchor for clients
  // opened after process restart or a revoked lock. A path alone proves
  // nothing.
  Answer perform(int op, const QByteArray &data, PendingWrite &pending) {
    Answer fail;
    fail.status = MYPASS_UNAVAILABLE;
    if (stop)
      return fail;

    if (directory) {
      if (op == MYPASS_CREATE || op == MYPASS_UNLOCK) {
        Id origin{};
        PendingWrite disk{};
        if (!directory->prepare(op == MYPASS_CREATE, origin, disk)) {
          fail.status = MYPASS_MISSING;
          return fail;
        }
        if (op == MYPASS_UNLOCK) {
          if (expectedOrigin != Id{} && expectedOrigin != origin)
            return fail;
          if (pending.id != Id{} &&
              (pending.op == MYPASS_CREATE
                   ? (pending.id != origin || disk.id != Id{})
                   : (disk.id != pending.id || disk.op != pending.op ||
                      disk.target != pending.target)))
            return fail;
          expectedOrigin = origin;
          if (pending.id == Id{})
            pending = disk;
        }
      } else if (!directory->check(false))
        return fail;
    }
    if (!opened) {
      if (op != MYPASS_CREATE && op != MYPASS_UNLOCK)
        return fail;
      fail.status = core.open(path);
      opened = fail.status == MYPASS_OK;
      if (!opened)
        return fail;
    }
    PendingWrite reserved{};
    if (directory)
      core.beforeWrite = [this, &reserved](int change, Id id, Id item) {
        PendingWrite w{change, id, item};
        if (!directory->reserve(w))
          return false;
        reserved = w;
        return true;
      };
    auto result = core.call(op, data, &stop);
    core.beforeWrite = {};
    if (op == MYPASS_CREATE && result.durable != Id{})
      expectedOrigin = result.durable;
    if (reserved.id != Id{} && op == MYPASS_CREATE &&
        result.status == MYPASS_COMMITTED && !directory->check(false)) {
      result.status = MYPASS_UNCERTAIN;
    }
    if (reserved.id != Id{}) {
      if (op == MYPASS_CREATE)
        expectedOrigin = reserved.id;
      if (result.definitelyNotCommitted &&
          directory->rejected(reserved, result)) {
        if (op == MYPASS_CREATE)
          expectedOrigin = {};
        return result;
      }
      if (result.status != MYPASS_COMMITTED ||
          (op != MYPASS_CREATE && !directory->confirmed(reserved))) {
        pending = reserved;
        result.definitelyNotCommitted = false;
        result.status = MYPASS_UNCERTAIN;
        result.durable = reserved.id;
        result.target = reserved.target;
        return result;
      }
    }
    if (result.status < 0)
      return result;
    if (directory && !directory->check(false))
      return fail;
    if (op == MYPASS_UNLOCK && pending.op != MYPASS_CREATE) {
      if (expectedOrigin == Id{})
        return fail;
      auto proof = core.call(
          MYPASS_RECONCILE,
          QByteArray(reinterpret_cast<const char *>(expectedOrigin.data()), 16),
          &stop);
      if (!receiptMatches({MYPASS_CREATE, expectedOrigin, {}}, proof)) {
        fail.status =
            proof.status == MYPASS_MISSING ? MYPASS_MISSING : MYPASS_CONFLICT;
        return fail;
      }
    }
    if (directory && op == MYPASS_RECONCILE && pending.op != MYPASS_CREATE &&
        receiptMatches(pending, result) && !directory->confirmed(pending))
      return fail;
    return result;
  }

public:
  std::function<void(bool)> switchState;
#ifdef MYPASS_TEST_HARNESS
  explicit Window(QByteArray fixturePath) : path(std::move(fixturePath)) {
    setup();
  }
#endif
  explicit Window(std::unique_ptr<VaultDir> dir)
      : directory(std::move(dir)), path(directory->path()) {
    const auto state = directory->inspect();
    unsafe = state == Presence::Unsafe;
    requiresUnlock = state == Presence::Existing;
    setup();
  }
  bool canSwitch() const {
    return !active && !busy && !failed && !recoveryOnly;
  }
  void deactivate() {
    password.setText({});
    confirmation.setText({});
    seal();
  }

private:
  void setup() {
    setWindowTitle("MyPass");
    idle.setSingleShot(true);
    idle.setInterval(5 * 60 * 1000);
    connect(&idle, &QTimer::timeout, this, [this] { seal(); });
    resize(760, 480);
    worker->moveToThread(&thread);
    connect(&thread, &QThread::finished, worker, &QObject::deleteLater);
    thread.start();
    auto root = new QVBoxLayout(this);

    auto bar = new QHBoxLayout;
    tabs.addTab("&Entries");
    tabs.addTab("&Trash");
    bar->addWidget(&tabs);
    bar->addStretch();
    bar->addWidget(&lock);
    root->addLayout(bar);
    tree.setHeaderLabels({"Entry ID", "State"});
    tree.setRootIsDecorated(false);
    tree.setUniformRowHeights(true);
    tree.setAccessibleName("Vault entries");
    search.setClearButtonEnabled(true);
    search.setPlaceholderText("Search entry IDs");
    search.setAccessibleName("Search entry IDs");
    password.setEchoMode(QLineEdit::Password);
    password.setPlaceholderText("Master password");
    password.setAccessibleName("Master password");
    confirmation.setEchoMode(QLineEdit::Password);
    confirmation.setPlaceholderText("Confirm master password");
    confirmation.setAccessibleName("Confirm master password");
    confirmation.setObjectName("confirmation");
    for (auto field : {&password, &confirmation}) {
      field->setMaxLength(1024);
      field->setDragEnabled(false);
      field->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhNoPredictiveText |
                                 Qt::ImhSensitiveData);
    }
    password.setObjectName("password");
    enter.setObjectName("enter");
    lock.setObjectName("lock");
    add.setObjectName("new");
    move.setObjectName("move");
    edit.setObjectName("edit");
    resolve.setObjectName("resolve");
#ifdef MP_SHARED_STYLE
    smallthingz::useFlatTabs(&tabs);
    smallthingz::useSlimBars(tree, "vault");
#endif
    auto gate = new QHBoxLayout;
    gate->addWidget(&password);
    gate->addWidget(&confirmation);
    gate->addWidget(&enter);
    root->addLayout(gate);
    root->addWidget(&search);
    root->addWidget(&tree, 1);
    auto row = new QHBoxLayout;
    row->addWidget(&add);
    row->addWidget(&edit);
    row->addWidget(&move);
    row->addStretch();
    row->addWidget(&resolve);
    root->addLayout(row);
    status.setText(
        unsafe ? "Unsafe or incomplete vault storage. Access disabled."
        : requiresUnlock ? "Vault locked"
                         : "No vault here yet. Create one to begin.");
    status.setWordWrap(true);
    status.setTextFormat(Qt::PlainText);
    root->addWidget(&status);
    root->addWidget(new QLabel("Central sync unavailable"));
    connect(&enter, &QPushButton::clicked, this, [this] {
      const bool unlock = created || requiresUnlock;
      const bool match =
          unlock || !directory || confirmation.text() == password.text();
      auto b = password.text().toUtf8();
      password.setText({});
      confirmation.setText({});
      if (!match || b.isEmpty() || b.size() > 1024) {
        wipe(b);
        status.setText(!match ? "Passwords do not match."
                              : "Enter a password of 1 to 1024 UTF-8 bytes.");
        return;
      }
      request(unlock ? MYPASS_UNLOCK : MYPASS_CREATE, std::move(b));
    });
    connect(&password, &QLineEdit::returnPressed, &enter, &QPushButton::click);
    connect(&lock, &QPushButton::clicked, this, [this] { seal(); });
    connect(&tabs, &QTabBar::currentChanged, this, [this] {
      if (active && !busy && !recovering())
        reload();
    });
    connect(&tree, &QTreeWidget::currentItemChanged, this,
            [this] { controls(); });
    connect(&search, &QLineEdit::textChanged, this, [this] { filter(); });
    connect(&add, &QPushButton::clicked, this, [this] { editNote(true); });
    connect(&edit, &QPushButton::clicked, this, [this] {
      if (index() >= 0)
        request(MYPASS_READ_LOCAL, reference(rows.at(index()).ref));
    });
    connect(&move, &QPushButton::clicked, this, [this] {
      if (index() >= 0)
        request(tabs.currentIndex() ? MYPASS_RESTORE : MYPASS_DELETE,
                reference(rows.at(index()).ref));
    });
    connect(&resolve, &QPushButton::clicked, this, [this] {
      if (!recoveryOnly || !recovering())
        return;
      request(MYPASS_RECONCILE,
              QByteArray(reinterpret_cast<const char *>(uncertain.data()), 16));
    });
    auto shortcut = new QShortcut(QKeySequence("Ctrl+L"), this);
    shortcut->setContext(Qt::WindowShortcut);
    connect(shortcut, &QShortcut::activated, this, [this] { seal(); });
    auto find = new QShortcut(QKeySequence::Find, this);
    connect(find, &QShortcut::activated, this, [this] {
      if (active)
        search.setFocus();
    });
    controls();
  }

public:
  bool settled() const { return !busy; }
  QString message() const { return status.text(); }
  ~Window() override {
    stop = true;
    ++generation;
    QMetaObject::invokeMethod(
        worker,
        [this] {
          if (opened) {
            core.lock();
            core.close();
          }
        },
        Qt::BlockingQueuedConnection);
    thread.quit();
    thread.wait();
  }
};
} // namespace mp
