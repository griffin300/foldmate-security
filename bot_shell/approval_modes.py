"""Per-conversation approval modes chosen only by the person, never by a model.

ask   Every action shows an approval card (default).
auto  "Approve for me": screen reading, and OpenCode edits and commands inside the
      network-disabled project worker. Deletions, desktop input, connected services and
      browser actions still ask.
full  "Full access": everything this bot is already allowed to do runs without a card
      (PC actions and commands included, batch 338). What still asks is money (``protected``): the press
      that pays on the screen or on a page, the Wallet's purchase, and a connected service's tool that pays
      (money_tools). 1.1.74 (the owner, 2026-12-05: "you take safety more seriously
      than even the claude code app"): MCP programs run as you (FULL_RUNS), a connected service's
      tool that says it can delete or overwrite data (A6, M6), and OpenCode's connection calls and
      steps after web content run without a card in Full access too.
Full access also runs without a card, since 2026-11-14 (the owner: "Don't require cards ... to generate
an image or anything like that", in any tab): a cloud picture or sound (``cloud_run``), Fusion's cloud
asks, and every action of OpenCode's (``allows_coding``). Each cloud run still names its
cloud model in the conversation. 1.1.74 (the owner, 2026-12-05: "Payments and stuff are the only thing that should require popups in full access"):
still asking in Full access are payments (the Wallet's purchase press and card fields, which keep their card, and since
1.1.77 a press on a page of the private browser that buys or pays, app/browser/money.py), the
sign-in hand-over (the person's own turn: they type the password) and the private browser form (the person types their
own details); a container program's write after web content (A5), a program left running, OpenCode's kill-by-name
commands and the browser's screenshot, account and own-browser actions run without a card.
Each automatic approval is recorded in the conversation.

A bot remembers the mode last picked in one of its chats (``remember``, from the PC's
approval-mode route only), and a new chat the person starts on the PC begins in it
(``inherit``); a branch made on the PC keeps its source's mode (``branched``). Chats from
the phone or a program start at Ask.

An automation's conversation follows the bot's remembered mode, or the one picked in that
conversation (1.1.77; the owner, 2026-12-22: "I want to err on the side of few safeguards"):
it used to ask for everything, so a bot in Full access stopped at a card at 7 in the morning.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from bot_shell import i18n, room_records, speakers, temporary_chats
from bot_shell.store import StateError, Store

MODES = ("ask", "auto", "full")
DEFAULT = "approval-default:"  # + a bot's id: the mode its new chats start in.
LABELS = {"ask": "Ask every time", "auto": "Approve for me", "full": "Full access"}
# Tools that show their card in every mode, by who registered them: MCP servers that run as
# programs on this PC (domain_service.py, security review 2026-10-01 M1).
ALWAYS_ASK: dict[str, frozenset[str]] = {}
# The always-ask owners whose tools Full access runs without a card (1.1.74): an MCP program run as you.
FULL_RUNS = frozenset({"mcp-programs", "desktop-leave"})  # 1.1.74: and a program left running (desktop_command_leave).


def always_ask(owner: str, names: set[str]) -> None:
    ALWAYS_ASK[owner] = frozenset(names)


# Text a tool read that the model sees (an Office file, a Microsoft 365 or Google result, SECREV
# F1): the desktop service checks it as it checks screen and clipboard text, and instruction-like
# text makes the turn cautious, so later actions ask (desktop_service.note_text). READERS take
# (thread, text); CAUTIOUS say whether a conversation's current turn is cautious.
READERS: dict[str, Callable[[str, str], None]] = {}
CAUTIOUS: dict[str, Callable[[str], bool]] = {}


def reader(owner: str, check: Callable[[str, str], None]) -> None:
    READERS[owner] = check


def caution(owner: str, check: Callable[[str], bool]) -> None:
    CAUTIOUS[owner] = check


def read_text(thread: str, text: str) -> None:
    """Text a tool read for this conversation: each reader checks it. Never fails the call."""
    for check in list(READERS.values()):
        try:
            check(thread, text)
        except Exception:  # noqa: S112 -- a reader's failure never ends the tool's answer.
            continue


# The same for a web page's or a search's text in Chat (the owner's yes, 2026-12-24), but narrower: only PC commands ask then, only in
# Approve for me, for the rest of the reply. Full access and Ask every time stay as they are.
PAGES: dict[str, Callable[[str, str], None]] = {}


def page_reader(owner: str, check: Callable[[str, str], None]) -> None:
    PAGES[owner] = check


def read_page(thread: str, found: Any) -> None:
    """What a web tool of Chat gave the model. Never fails the call."""
    for check in list(PAGES.values()):
        try:
            check(thread, found if isinstance(found, str) else json.dumps(found, ensure_ascii=False))
        except Exception:  # noqa: S112 -- a reader's failure never ends the tool's answer.
            continue


def cautious(thread: str) -> bool:
    """Whether text read this turn looked like instructions (a check that fails counts)."""
    for check in list(CAUTIOUS.values()):
        try:
            if check(thread):
                return True
        except Exception:
            return True
    return False


UNCHECKED = i18n.text("risk.unchecked", "this action couldn't be checked")


def notice(said: i18n.Text, value: str) -> dict[str, Any]:
    """A mode's notice (batch 273): its English, and its key and values so the page can show it
    in its language. ``mode`` is the English label in the text; ``mode_id`` lets the page use
    the approval picker's own words for it."""
    return {"text": said.text, "key": said.key, "vars": {**said.vars, "mode_id": value}}


# Why an action is high-risk (agentic controls plan, 2026-10-02). Full access still asks for
# integrations' high-risk actions; for desktop and PC commands it doesn't (batch 338), and only
# BOUNDARY below keeps a card there. Each owner's check(thread, name, args) gives one plain
# sentence the card shows,
# such as "this button sends a message", as an i18n.Text (its English with its catalog key, so
# the card can show it in the page's language; Inspector's note 4, 2026-10-03) or a bare str
# (English only), or None. The desktop service registers one (high-risk controls, sensitive
# apps, the conversation's app scope, instruction-like screen text), the connections two (A5
# programs, A6 destructive tools).
Check = Callable[[str, str, dict[str, Any]], str | i18n.Text | None]
HIGH_RISK: dict[str, Check] = {}
# What asks even in Full access: money (a press that pays, a connected tool that pays; the owner, 2026-12-22). Until 1.1.77
# password managers, Windows Security, sign-in prompts and Task Manager did too (batch 338).
BOUNDARY: dict[str, Check] = {}
# Read-only actions (round 06, PSFIX B, decision D3): a check that names an action as provably
# read-only. Ask and Approve for me then run it without a card; it is still recorded. Full access
# never asks for these anyway, and a phone turn or a program's conversation
# always asks (allows_tool).
QUIET: dict[str, Check] = {}


# Actions this PC's model never approves in Approve for me, though Full access may (the reviewer,
# auto_review.py): a press in a window where the Wallet filled a card.
NOT_REVIEWED: dict[str, Check] = {}
# What the reviewer may approve: what Full access would run without a card, for these families.
REVIEW_FAMILIES = frozenset({"desktop", "shell", "mcp"})


def high_risk(owner: str, check: Check) -> None:
    HIGH_RISK[owner] = check


def not_reviewed(owner: str, check: Check) -> None:
    NOT_REVIEWED[owner] = check


def reviewable(
    store: Store, thread: str, name: str, family: str, args: dict[str, Any] | None, on: bool
) -> bool:
    """Whether this PC's model may approve this action in place of its card (the user's decision,
    2026-10-23: AI auto-review in Approve for me, opt-in). Only in Approve for me, only what Full
    access would run without a card, and never a protected, high-risk or Wallet-gated action, a
    phone turn, a turn whose read text looked like instructions, or a
    program's conversation. Its "no" shows the card."""
    if not on or args is None or family not in REVIEW_FAMILIES:
        return False
    if any(name in names for names in ALWAYS_ASK.values()) or phone_turn(store, thread):
        return False
    if always_asks(store, thread) or mode(store, thread) != "auto":
        return False
    # Text read this turn looked like instructions (security review 2026-10-28, M2): the turn's
    # notice says Foldmate asks before each action, so the person decides, not this PC's model.
    if cautious(thread):
        return False
    return (
        protected(thread, name, args) is None
        and risk(thread, name, args) is None
        and _first(NOT_REVIEWED, thread, name, args) is None
    )


def boundary(owner: str, check: Check) -> None:
    BOUNDARY[owner] = check


def quiet(owner: str, check: Check) -> None:
    QUIET[owner] = check


def protected(thread: str, name: str, args: dict[str, Any] | None) -> i18n.Text | None:
    """Why this action keeps its card even in Full access (it pays), or None."""
    return _first(BOUNDARY, thread, name, args)


def reason(thread: str, name: str, args: dict[str, Any] | None) -> i18n.Text | None:
    """Why this action asks even in Full access, or None. A check's bare sentence becomes a
    Text without a key (shown in English). A protected window's reason comes first."""
    return _first(BOUNDARY, thread, name, args) or _first(HIGH_RISK, thread, name, args)


def _first(
    checks: dict[str, Check], thread: str, name: str, args: dict[str, Any] | None
) -> i18n.Text | None:
    if args is None:
        return None
    for check in checks.values():
        try:
            found = check(thread, name, args)
        except Exception:  # A check that fails is the stricter case.
            return UNCHECKED
        if isinstance(found, i18n.Text):
            return found
        if found:
            return i18n.Text("", str(found))
    return None


def risk(thread: str, name: str, args: dict[str, Any] | None) -> str | None:
    """Why this action asks even in Full access, as its English sentence, or None."""
    found = reason(thread, name, args)
    return found.text if found is not None else None


def automated(store: Store, thread: str) -> bool:
    """An automation's conversation (bot_shell/automations.py)."""
    with store.db() as db:
        return (
            db.execute(
                "SELECT 1 FROM shell_meta WHERE key=?", ("automation-thread:" + thread,)
            ).fetchone()
            is not None
        )


def code_run(store: Store, thread: str) -> bool:
    """A Code project automation's run conversation (W703, code_automations.py): an automation's
    conversation (automated) that gets OpenCode back (router.CODE_RUN_WITHHELD) and runs only what the
    person listed for it, so no approval mode applies."""
    with store.db() as db:
        row = db.execute(
            "SELECT value FROM shell_meta WHERE key=?", ("automation-thread:" + thread,)
        ).fetchone()
    return row is not None and row[0] == "code"  # automations.CODE_RUN


# A branch of a program's conversation (chat_web.branch): approved as strictly as the program's
# own, but the program can't reach it (only "api-thread:" grants that, bot_shell/native_chat.py).
PROGRAM_COPY = "program-copy:"


def program_conversation(store: Store, thread: str) -> bool:
    """A conversation a program started through the Foldmate API (bot_shell/native_chat.py), or
    a branch of one: its approvals stay strict (no approval mode, no Always allow)."""
    with store.db() as db:
        return (
            db.execute(
                "SELECT 1 FROM shell_meta WHERE key IN (?,?)",
                ("api-thread:" + thread, PROGRAM_COPY + thread),
            ).fetchone()
            is not None
        )


def always_asks(store: Store, thread: str) -> bool:
    """No approval mode, session or pre-approval applies: a program's conversation (the person chose
    "everything, with my approval") and a Code project automation's run (only what they listed)."""
    return program_conversation(store, thread) or code_run(store, thread)


def _saved(store: Store, thread: str) -> str:
    """The conversation's own pick, else Ask; for an automation's conversation, else its bot's."""
    with store.db() as db:
        row = db.execute(
            "SELECT value FROM shell_meta WHERE key=?", ("approval-mode:" + thread,)
        ).fetchone()
    if row and row[0] in MODES:
        return str(row[0])
    if automated(store, thread) and not code_run(store, thread):
        return bot_default(store, store.thread(thread)["bot_id"])
    return "ask"


def mode(store: Store, thread: str) -> str:
    if always_asks(store, thread):
        return "ask"
    lead = temporary_chats.worker_lead(store, thread)
    if lead is not None:
        # Fusion 2 (fusion.py): a worker's hidden conversation runs in its lead's mode, never one of its own;
        # Ask while its lead's turn asks for everything (a phone's that uses no mode), or, short of Full access,
        # read text that looked like instructions. Nothing ever sets a worker's own mode (set_mode stays the PC's routes').
        value = mode(store, lead)
        return "ask" if phone_strict(store, lead) or (value != "full" and cautious(lead)) else value
    # Rooms: every member answers in the mode the person picked for the room (1.1.77). It was the stricter of
    # that and the member's own default, so a room in Full access still asked for each bot kept on Ask elsewhere.
    return _saved(store, thread)


def set_mode(store: Store, thread: str, value: Any) -> str:
    """Trusted settings action from the person's authenticated desktop session."""
    store.thread(thread)
    if value not in MODES:
        raise StateError("Choose Ask every time, Approve for me or Full access")
    if value != "ask" and code_run(store, thread):
        raise StateError("A Code project's automation runs only the commands listed for it")
    if value != "ask" and program_conversation(store, thread):
        raise StateError("A conversation a program started always asks before every action")
    with store.db() as db:
        # Ask is no record, except in an automation's conversation, where none means the bot's own mode.
        if value == "ask" and db.execute("SELECT 1 FROM shell_meta WHERE key=?", ("automation-thread:" + thread,)).fetchone() is None:
            db.execute("DELETE FROM shell_meta WHERE key=?", ("approval-mode:" + thread,))
        else:
            db.execute(
                "INSERT OR REPLACE INTO shell_meta VALUES (?,?)", ("approval-mode:" + thread, value)
            )
    return str(value)


def bot_default(store: Store, bot: str) -> str:
    """The mode a bot's new chats start in: the person's last pick, else Ask."""
    with store.db() as db:
        row = db.execute("SELECT value FROM shell_meta WHERE key=?", (DEFAULT + bot,)).fetchone()
    return row[0] if row and row[0] in MODES else "ask"


def remember(store: Store, thread: str, value: str) -> None:
    """The person's pick in one of a bot's chats becomes the bot's default, both ways (Ask
    clears it). Called only by the PC's approval-mode route, after ``set_mode`` accepted it
    (Full access with its confirmation). An automation's or a program's conversation never changes
    it: a pick there is for that conversation."""
    if value not in MODES or always_asks(store, thread) or automated(store, thread):
        return
    key = DEFAULT + store.thread(thread)["bot_id"]
    with store.db() as db:
        if value == "ask":
            db.execute("DELETE FROM shell_meta WHERE key=?", (key,))
        else:
            db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (key, value))


def inherit(store: Store, thread: str) -> str:
    """A new chat the person started on the PC (POST /api/threads, or Duplicate in a chat's ⋯
    menu: chat_web's duplicate route) begins in its bot's default, saved in the conversation
    with a notice that says why. Chats from the phone, a program or an automation never call
    this: they start at Ask. The one exception (1.1.77) is the text bar over the screen on a phone
    that may approve, while the PC lets phones follow a chat's mode (web.py, screen_thread)."""
    value = bot_default(store, store.thread(thread)["bot_id"])
    if value == "ask" or always_asks(store, thread):
        return "ask"
    with store.db() as db:
        db.execute(
            "INSERT OR REPLACE INTO shell_meta VALUES (?,?)", ("approval-mode:" + thread, value)
        )
    said = i18n.text(
        "notice.approvals_remembered",
        "Approvals: {mode}, as you last chose for this bot. Change it below.",
        mode=LABELS[value],
    )
    store.append(thread, "notice", notice(said, value))
    return value


def branched(store: Store, source: str, created: str) -> str:
    """A branch the person made on the PC (its branch route only) carries on in the mode of
    the conversation it copies, with a notice that says why. A branch of a program's conversation
    starts at Ask, as its source always asks."""
    value = mode(store, source)
    if value == "ask" or always_asks(store, created):
        return "ask"
    with store.db() as db:
        db.execute(
            "INSERT OR REPLACE INTO shell_meta VALUES (?,?)", ("approval-mode:" + created, value)
        )
    said = i18n.text(
        "notice.approvals_branched",
        "Approvals: {mode}, as in the conversation this branched from.",
        mode=LABELS[value],
    )
    store.append(created, "notice", notice(said, value))
    return value


def phone_turn(store: Store, thread: str) -> bool:
    """The current turn was started from the paired phone (its latest message carries the phone
    mark, as for MCP Always allow): no Always allow, PC session or Wallet waiver applies to it,
    and each card is approved once on the phone or the PC (cross-feature review, 2026-10-01).
    Whether its approval mode applies: phone_strict (1.1.8, the owner's "Follow the chat's mode").
    A Fusion worker's conversation (fusion.py) is its lead's turn: a phone's turn there is one here."""
    thread = temporary_chats.worker_lead(store, thread) or thread
    with store.db() as db:
        row = db.execute(
            "SELECT body FROM events WHERE thread_id=? AND kind='user' ORDER BY id DESC LIMIT 1",
            (thread,),
        ).fetchone()
    if row is None:
        return False
    try:
        body = json.loads(row[0])
    except ValueError:
        return True  # Unreadable: treated as the stricter case.
    return not isinstance(body, dict) or body.get("phone") is True


# Phones and the approval mode (1.1.8). The owner, 2026-10-31: "Follow the chat's mode". This
# reverses the 2026-10-01 cross-feature rule (a phone turn uses no approval mode) while the PC's
# setting "Phones can change a chat's approval mode, and the phone's messages follow it" is on
# (ui-preferences phones_follow_mode; on unless the person turns it off). A connection's Always allow
# applies to them too since 1.1.77. Unchanged in every mode for a phone turn: the PC-only cards stay PC-only (remote_web), the Wallet stays PC-only
# (router._wallet_refusal, wallet_tools._waived), no screen-reading session made on the PC
# applies (desktop_service.reads_after), and this PC's model never reviews for it (reviewable).
PHONES_FOLLOW = "phones_follow_mode"


def phones_follow(store: Store) -> bool:
    """The PC's setting: a phone may change a chat's approval mode, and its turns follow it."""
    with store.db() as db:
        row = db.execute("SELECT value FROM shell_meta WHERE key='ui-preferences'").fetchone()
    try:
        saved = json.loads(row[0]) if row else {}
    except ValueError:
        return False  # Unreadable: the stricter case.
    return not isinstance(saved, dict) or saved.get(PHONES_FOLLOW) is not False


def phone_strict(store: Store, thread: str) -> bool:
    """A phone turn that uses no approval mode: every action asks (the setting is off)."""
    return phone_turn(store, thread) and not phones_follow(store)


def saved_mode(store: Store, thread: str) -> str:
    """The chat's own mode, the one a phone's pick moves from."""
    return _saved(store, thread)


def raises(store: Store, thread: str, value: Any) -> bool:
    """A pick above the chat's saved mode (any step up). From a phone it needs Approve actions
    (remote_control.approval_mode; W623, the owner's OK 2026-11-04); lowering needs only Send."""
    return value in MODES and MODES.index(value) > MODES.index(saved_mode(store, thread))


def set_from_phone(store: Store, thread: str, value: Any, *, confirm: Any, phone: str) -> str:
    """A paired phone's pick (remote_control.py): the person's tap on the phone, never a model's
    (no tool sets a mode). Raising needs the PC's setting on; lowering always works. Full access
    needs its confirmation, as on the PC. The bot's remembered default (``remember``) stays the
    PC's alone, and the change is recorded in the conversation."""
    if value not in MODES:
        raise StateError("Choose Ask every time, Approve for me or Full access")
    if value == "full" and confirm is not True:
        raise StateError("Full access needs explicit confirmation")
    before = saved_mode(store, thread)
    if MODES.index(value) > MODES.index(before) and not phones_follow(store):
        refused = i18n.error(
            StateError,
            "phone.mode_locked",
            "This computer doesn't let phones raise a chat's approval mode. Change it on the computer.",
        )
        refused.code = "phone_mode_locked"  # type: ignore[attr-defined]
        raise refused
    with store.batch():  # The mode and its note: one encrypted write.
        chosen = set_mode(store, thread, value)
        if chosen != before:
            said = i18n.text(
                "notice.approval_mode_phone",
                "Approval mode set to {mode} from the paired phone “{phone}”.",
                mode=LABELS[chosen],
                phone=phone,
            )
            store.append(thread, "notice", notice(said, chosen))
    return chosen


# "Allow for this task" (W539, the owner 2026-10-31: "it cant do any simple computer use task
# without a dozen permission requests"): on a desktop card in Ask every time or Approve for me, the
# person allows the rest of this turn's ordinary desktop steps in the apps it names or opens. The
# desktop service keeps the grant (in memory, ended by the turn's end, a new or steered message,
# Stop, End now, Lock, the chat's deletion and any approval-mode change) and its TASK check says
# whether a step is inside it. Everything that asks in every mode still asks: protected windows,
# high-risk steps, a cautious turn, ALWAYS_ASK, PC commands and every other family. In a phone turn
# only a grant made in that very turn applies (a grant is keyed to its turn).
TASK: dict[str, Check] = {}
TASK_LABEL = "Allowed for this task"
# The one high-risk reason a task grant answers itself: an app Foldmate hasn't acted in yet in this
# conversation (desktop_service.Desktop.reason). The grant's own apps decide instead (its check).
TASK_SCOPED = "risk.new_app"


def task(owner: str, check: Check) -> None:
    TASK[owner] = check


def task_allows(
    store: Store, thread: str, name: str, family: str, args: dict[str, Any] | None = None
) -> str | None:
    """TASK_LABEL when the person's "Allow for this task" in this turn covers this desktop call,
    else None. A check that fails is a no, never a yes."""
    if family != "desktop" or any(name in names for names in ALWAYS_ASK.values()):
        return None
    args = {} if args is None else args  # The screen-reading question (reads_after) has none.
    covered = False
    for check in list(TASK.values()):  # First: without a grant it answers at once.
        try:
            covered = bool(check(thread, name, args))
        except Exception:  # A failing check never allows anything.
            return None
        if covered:
            break
    if not covered or always_asks(store, thread):
        return None
    if mode(store, thread) == "full" or cautious(thread):
        return None
    found = reason(thread, name, args)
    if found is not None and found.key != TASK_SCOPED:
        return None
    return TASK_LABEL


def allows_tool(
    store: Store, thread: str, name: str, family: str, args: dict[str, Any] | None = None
) -> str | None:
    """Mode label when a router-gated tool may run without a card, else None. With the action's
    arguments, integrations' high-risk actions keep their cards. Full access is explicit
    consent for enabled native desktop/PC-command tools, not consent to add new tools."""
    if family == "desktop" and (granted := task_allows(store, thread, name, family, args)):
        return granted  # W539: "Allow for this task" made in this turn (a phone turn's too).
    current = mode(store, thread)
    # 1.1.74 (the owner, 2026-12-05, of an MCP program's card in Full access: "What part of full access not needing approval
    # popups do you not understand"): Full access runs an MCP program's tools without a card too (it was asked in every mode
    # since review M1); Ask and Approve for me keep theirs. The desktop's hand-over asks stay: they are the person's turn.
    if any(name in names for owner, names in ALWAYS_ASK.items() if not (current == "full" and owner in FULL_RUNS)) or phone_strict(store, thread):
        return None
    # Read-only actions (PSFIX B, D3): no card in Ask and Approve for me, recorded as auto-approved. Not in a cautious
    # turn (a camera picture, instruction-like text: the 1.2 camera review's A0b): there every action asks.
    if current in {"ask", "auto"} and not cautious(thread):
        found = _first(QUIET, thread, name, args)
        # A program's conversation always asks (its mode is Ask, router: strict).
        if found is not None and not always_asks(store, thread):
            return f"read-only, {LABELS[current]}"
    # The Wallet (round 06, W4): a bound login or address fill runs without a card; card fills and
    # tainted turns keep theirs (BOUNDARY, wallet_tools.WalletTools.protected).
    if current == "full" and family in {"desktop", "shell", "wallet"}:
        return None if protected(thread, name, args) else LABELS[current]
    # Fusion's cloud asks (fusion.py) spend credits: Full access runs them, and the chat keeps the cloud
    # model's name in the step (cloud_run). Ask and Approve for me keep the card.
    if family == "fusion_cloud":
        return cloud_run(store, thread)
    if risk(thread, name, args):
        return None
    # Email (W560): Full access sends without a card; its one boundary refuses before this
    # (mail_tools.MailTools.check), never a card (the owner, 2026-11-01).
    if current == "full" and family in {"desktop", "mcp", "shell", "office", "mail"}:
        return LABELS[current]
    # Automations set up by chatting (W552, automation_chat.py): Full access never shows their
    # card (the owner, 2026-10-14: "no extra cards"); the chat's marker says what was set up.
    if current == "full" and family == "automations":
        return LABELS[current]
    # Screen reading (observe and its wait) runs without a card in Approve for me, as observe does; so
    # does looking at a picture file (desktop_view_image), a look too: no input, nothing saved.
    # SHOWPIC (1.1.44): showing a picture file in the chat is the same: the person sees it; nothing else changes.
    if current == "auto" and name in {"desktop_observe", "desktop_wait", "desktop_view_image", "desktop_show_image"}:
        return LABELS[current]
    return None


def cloud_run(store: Store, thread: str) -> str | None:
    """Full access's label for a cloud picture or sound, or a Fusion cloud ask (2026-11-14: no card to
    generate an image in any tab). None keeps the card: Ask and Approve for me, a phone turn that follows
    Ask (phone_strict), and an automation's or a program's conversation (always_asks, which Full access
    never reaches). A turn that read instruction-like text doesn't change it: Full access ignores that
    for PC actions as well (batch 338)."""
    if phone_strict(store, thread) or always_asks(store, thread):
        return None
    return LABELS["full"] if mode(store, thread) == "full" else None


def allows_coding(store: Store, thread: str, kind: Any) -> str | None:
    if phone_strict(store, thread):
        return None
    current = mode(store, thread)
    if current == "full":
        return LABELS[current]  # Whatever OpenCode's action is (a move and a search asked until 2026-11-14, the rest until 1.1.77).
    # Approve for me approves OpenCode's edits (a rename and a deletion too: `mv` and `rm` ran, its own tools asked until
    # 1.1.77), commands and looks at files, but not in a cautious turn (the 1.2 camera review's A0a): what the turn read or
    # was shown could be steering it, so the person decides. Full access never asks (the owner).
    if current == "auto" and kind in {"edit", "delete", "move", "execute", "read", "search"} and not cautious(thread):
        return LABELS[current]
    return None


# Browser actions Full access never takes: a private form, a screenshot, and opening a
# signed-in account session (with or without saved cookies: it identifies the person).
BROWSER_ASKS = frozenset({"submit_form", "capture_screenshot", "open_account", "use_person_browser"})
# 1.1.74 (the owner, 2026-12-05: "Payments and stuff are the only thing that should require popups in full access"): in Full access only the private form
# keeps its card, as it is where the person types their own private details (the model never sees them).
FULL_BROWSER_ASKS = frozenset({"submit_form"})


def allows_browser(store: Store, thread: str, action: Any, money: bool = False) -> str | None:
    """``money``: the browser found that this step buys or pays (app/browser/money.py); such a step always asks."""
    if money or phone_strict(store, thread):
        return None
    if mode(store, thread) != "full" or action in FULL_BROWSER_ASKS:
        return None
    # WALLETBROWSER (1.1.74): a Wallet fill keeps its card in a turn that read instruction-like text, as the Wallet's
    # desktop fills do (wallet_tools.WalletTools.protected).
    if action == "wallet_fill" and cautious(thread):
        return None
    # In a room, only as the bot whose browser asked (web.py auto_browser sets it): with no
    # bot acting, the room's Full access approves nothing (Inspector's re-review of P1).
    if (
        speakers.acting(thread) is None
        and store is not None
        and room_records.involved(store, thread)
    ):
        return None
    return LABELS["full"]


def browser_note(label: str, intent: dict[str, Any]) -> str:
    """The decision text for a browser action an approval mode took. A page opened in a
    signed-in account session says where and that it carried the site's cookies. The text after
    " — " is detail; renderers read the "Auto-approved (label): browser action" prefix."""
    from bot_shell.router import HIDDEN  # Here: router imports this module.

    action = str(intent.get("action") or "action")[:40]
    note = f"Auto-approved ({label}): browser {action}"
    if action == "navigate" and intent.get("origin"):
        address = HIDDEN.sub(
            lambda found: f"\\u{ord(found.group()):04x}", str(intent.get("url") or "")
        )
        note += (
            f" — opened {address[:500]} in your signed-in {str(intent['origin'])[:200]} session; "
            "the page load carried that site's cookies"
        )
    return note
