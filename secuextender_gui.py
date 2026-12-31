#!/usr/bin/env python3
"""secuextender_gui.py - graphical front end for zyxel_sslvpn.py. It runs as your user and starts the client
as root through pkexec, so the system asks for your password at every connection. It asks you to confirm the
certificate of a server the first time, and again only if the certificate changes.

  ./secuextender_gui.py

Servers that connect successfully are saved, with the username, in ~/SecuExtender.xml. Passwords are saved
only if you ask, in the desktop keyring (Secret Service), never in that file.
Needs Tkinter (Debian/Ubuntu: python3-tk, Fedora: python3-tkinter) and pkexec (polkit). Remembering passwords
also needs secret-tool (Debian/Ubuntu: libsecret-tools, Fedora: libsecret) and a keyring such as gnome-keyring.
"""
import base64, hashlib, json, os, queue, re, shutil, subprocess, sys, tempfile, threading, urllib.request, webbrowser
import tkinter as tk
import xml.etree.ElementTree as ET
from tkinter import font, ttk
from types import SimpleNamespace
from xml.sax.saxutils import escape

import zyxel_sslvpn
from zyxel_sslvpn import __version__

try:  # optional, for the tray icon: python3-gi and gir1.2-ayatanaappindicator3-0.1
    import gi
    gi.require_version("Gdk", "3.0")
    gi.require_version("Gtk", "3.0")
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3 as AppIndicator, Gdk, GLib, Gtk
except (ImportError, ValueError):
    AppIndicator = None

NAME = "SecuExtender for Linux"
CONFIG = os.path.expanduser("~/SecuExtender.xml")
CLIENT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "zyxel_sslvpn.py")
REPO = "https://github.com/rainpwn/zyxel-secuextender-linux"
COFFEE = "https://buymeacoffee.com/rainpwn"
PACKAGE_DIR = "/usr/lib/zyxel-secuextender-linux"  # where the .deb puts this file
UNINSTALL = "sudo apt purge --autoremove zyxel-secuextender-linux"
KEYRING = shutil.which("secret-tool") if os.geteuid() else None  # as root it would not be the user's keyring
C = dict(bg="#f3f4f6", surface="#ffffff", line="#d8dce2", ink="#1d2329", muted="#5b6672", off="#a3acb6",
         accent="#1565c0", accent_hover="#0f4f99", accent_off="#a7bfe0", select="#dce8f8", hover="#eceff3",
         press="#e1e5ea", danger="#b42318", danger_hover="#fbeae8", ok="#1a7f37")


def load_servers():
    try:
        root = ET.parse(CONFIG).getroot()
    except (OSError, ET.ParseError):
        return []
    return [(s.findtext("host", "").strip(), s.findtext("user", "").strip()) for s in root.iter("server")]


def load_pins():
    """The certificate fingerprint accepted for each saved server."""
    try:
        root = ET.parse(CONFIG).getroot()
    except (OSError, ET.ParseError):
        return {}
    return {s.findtext("host", "").strip(): s.findtext("pin").strip()
            for s in root.iter("server") if s.findtext("pin")}


def load_flag(name):
    try:
        return ET.parse(CONFIG).getroot().get(name) == "yes"
    except (OSError, ET.ParseError):
        return False


def load_size():
    """The window size saved on the last close, as Tk's WIDTHxHEIGHT, or None."""
    try:
        size = ET.parse(CONFIG).getroot().get("size", "")
    except (OSError, ET.ParseError):
        return None
    return size if re.fullmatch(r"\d{3,5}x\d{3,5}", size) else None


def save_servers(servers, pins, reconnect, size, tray, two_factor):
    body = "".join(f"  <server>\n    <host>{escape(h)}</host>\n    <user>{escape(u)}</user>\n"
                   + (f"    <pin>{escape(pins[h])}</pin>\n" if h in pins else "") + "  </server>\n"
                   for h, u in servers)
    attrs = ((' reconnect="yes"' if reconnect else "") + (' tray="yes"' if tray else "")
             + (' twofactor="yes"' if two_factor else "") + f' size="{size}"')
    with open(CONFIG, "w", encoding="utf-8") as f:
        f.write(f'<?xml version="1.0" standalone="yes"?>\n<SecuExtender{attrs}>\n{body}</SecuExtender>\n')


def split_server(server):
    host, sep, port = server.rpartition(":")
    return (host, int(port)) if sep and port.isdigit() else (server, 443)


def secret(action, key, password=""):
    """lookup, store or clear the password saved in the desktop keyring for key = (host, port, user), through
    secret-tool. The password travels only on its stdin and stdout. Returns (ok, password or error message)."""
    host, port, user = key
    cmd = [KEYRING, action, "--",  # "--": a host or username starting with "-" is not an option
           "service", "zyxel-secuextender-linux", "host", host, "port", str(port), "username", user]
    if action == "store":
        cmd[2:2] = ["--label", f"{NAME}: {user}@{host}:{port}"]
    try:  # the timeout leaves time to answer the keyring's unlock prompt
        r = subprocess.run(cmd, input=password, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    except ValueError:  # the locale cannot encode the password; the exception's text would quote it
        return False, "the password cannot be encoded in the system locale"
    if r.returncode == 0 or action != "store" and not r.stderr:  # exit 1 and no message: nothing was there
        return True, r.stdout
    return False, r.stderr.strip() or "secret-tool failed"


def fingerprint(host, port):
    with zyxel_sslvpn.tls_connect(SimpleNamespace(host=host, port=port, insecure=True)) as s:
        return hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()


def latest_release():
    """Tag of the latest GitHub release, e.g. "v0.2.0", or None when GitHub cannot be reached."""
    try:
        api = REPO.replace("github.com", "api.github.com/repos") + "/releases/latest"
        with urllib.request.urlopen(api, timeout=5) as r:
            return json.load(r)["tag_name"]
    except (OSError, ValueError, KeyError):
        return None


def newer(tag):
    v = lambda s: tuple(int(x) for x in re.findall(r"\d+", s)[:3])
    return v(tag) > v(__version__)


def dot(size, color):
    """A filled circle with its edge blended into the window background; a canvas draws it jagged."""
    img, r = tk.PhotoImage(width=size, height=size), size / 2
    for y in range(size):
        for x in range(size):
            a = sum((x + i / 4 + .125 - r) ** 2 + (y + j / 4 + .125 - r) ** 2 <= r * r
                    for i in range(4) for j in range(4)) / 16
            img.put("#" + "".join(f"{round(int(C['bg'][k:k + 2], 16) * (1 - a) + int(color[k:k + 2], 16) * a):02x}"
                                  for k in (1, 3, 5)), (x, y))
    return img


def badge(color):
    """The application icon with a circle of color in its corner, for the tray."""
    img = tk.PhotoImage(data=ICONS["app@64"])
    for y in range(32, 64):
        for x in range(32, 64):
            d = (x - 47.5) ** 2 + (y - 47.5) ** 2
            if d <= 16 ** 2:
                img.put(color if d <= 12 ** 2 else "#ffffff", (x, y))
    return img


def monitor():
    """x, y, width and height of the usable area of the monitor under the pointer. None without GTK or on
    Wayland, where only the desktop knows where windows are."""
    if not AppIndicator or os.environ.get("WAYLAND_DISPLAY"):
        return None
    display = Gdk.Display.get_default()
    _, x, y = display.get_default_seat().get_pointer().get_position()
    m = display.get_monitor_at_point(x, y)
    area, k = m.get_workarea(), m.get_scale_factor()
    return area.x * k, area.y * k, area.width * k, area.height * k


def theme(root, px):
    base = font.nametofont("TkDefaultFont")
    title = base.copy(); title.configure(size=int(base.cget("size") * 1.35), weight="bold")
    s = ttk.Style(root)
    s.theme_use("clam")
    s.configure(".", background=C["bg"], foreground=C["ink"], bordercolor=C["line"], lightcolor=C["bg"],
                darkcolor=C["bg"], troughcolor=C["bg"], focuscolor=C["accent"], fieldbackground=C["surface"],
                selectbackground=C["select"], selectforeground=C["ink"], insertcolor=C["ink"])
    s.configure("Panel.TFrame", background=C["surface"])
    s.configure("Panel.TLabel", background=C["surface"])
    s.configure("Title.TLabel", background=C["surface"], font=title)
    s.configure("Muted.TLabel", foreground=C["muted"])
    s.configure("Online.TLabel", foreground=C["ok"])
    s.configure("Error.TLabel", foreground=C["danger"])
    s.configure("PanelMuted.TLabel", background=C["surface"], foreground=C["muted"])
    link = base.copy(); link.configure(underline=True)
    s.configure("Link.TLabel", foreground=C["accent"], font=link)
    s.configure("PanelLink.TLabel", background=C["surface"], foreground=C["accent"], font=link)
    s.configure("TSeparator", background=C["line"])
    s.configure("Panel.TCheckbutton", background=C["surface"], indicatorsize=px(12), indicatorbackground=C["surface"],
                indicatorforeground=C["accent"], upperbordercolor=C["off"], lowerbordercolor=C["off"])
    s.map("Panel.TCheckbutton", background=[("disabled", C["surface"]), ("active", C["surface"])],
          foreground=[("disabled", C["muted"])], indicatorbackground=[("pressed", C["press"]), ("disabled", C["bg"])],
          upperbordercolor=[("active", C["accent"])], lowerbordercolor=[("active", C["accent"])])

    for name, bg, fg, hover, press, off_bg, off_fg in [
            ("TButton", C["surface"], C["ink"], C["hover"], C["press"], C["surface"], C["off"]),
            ("Accent.TButton", C["accent"], "#ffffff", C["accent_hover"], C["accent_hover"], C["accent_off"], "#ffffff"),
            ("Danger.TButton", C["surface"], C["danger"], C["danger_hover"], C["danger_hover"], C["surface"], C["off"])]:
        s.configure(name, background=bg, foreground=fg, lightcolor=bg, darkcolor=bg, padding=(px(12), px(6)),
                    bordercolor=C["accent"] if name == "Accent.TButton" else C["line"], focuscolor=bg)
        state = [("disabled", off_bg), ("pressed", press), ("active", hover)]
        s.map(name, background=state, lightcolor=state, darkcolor=state, foreground=[("disabled", off_fg)],
              bordercolor=[("focus", C["ink"] if name == "Accent.TButton" else C["accent"])])

    s.configure("TEntry", padding=px(6), bordercolor=C["line"], lightcolor=C["surface"], darkcolor=C["surface"])
    s.map("TEntry", bordercolor=[("disabled", C["line"]), ("focus", C["accent"])],
          lightcolor=[("disabled", C["bg"]), ("focus", C["accent"])],
          fieldbackground=[("disabled", C["bg"])], foreground=[("disabled", C["muted"])])
    s.configure("TCombobox", padding=px(5), arrowcolor=C["muted"], background=C["surface"],
                lightcolor=C["surface"], darkcolor=C["surface"])
    s.map("TCombobox", bordercolor=[("disabled", C["line"]), ("focus", C["accent"])], background=[("active", C["hover"])],
          fieldbackground=[("disabled", C["bg"])], foreground=[("disabled", C["muted"])])
    root.option_add("*TCombobox*Listbox.selectBackground", C["select"])
    root.option_add("*TCombobox*Listbox.selectForeground", C["ink"])
    s.configure("TScrollbar", background=C["line"], bordercolor=C["bg"], lightcolor=C["line"],
                darkcolor=C["line"], arrowcolor=C["muted"], troughcolor=C["bg"], gripcount=0)
    s.map("TScrollbar", background=[("active", C["off"])])
    s.configure("TProgressbar", background=C["accent"], lightcolor=C["accent"], darkcolor=C["accent"],
                troughcolor=C["line"], bordercolor=C["line"], thickness=px(4))
    return title, link  # the caller keeps them: Tk deletes a named font when its Python object goes away


class App:
    def __init__(self, root):
        self.root, self.proc, self.closing, self.events, self.images = root, None, False, queue.Queue(), []
        self.servers, self.pins, self.latest, self.state = load_servers(), load_pins(), None, "idle"
        self.online = self.stopping = False
        self.code_win = None  # the dialog asking for the two-factor code, while it is open
        scale = float(root.tk.call("tk", "scaling")) / (96 / 72)  # 1.0 at 96 dpi
        self.px = lambda n: max(1, round(n * scale))
        self.icon_size = 36 if scale >= 1.5 else 18
        px = self.px
        self.fonts = theme(root, px)
        root.title(f"{NAME} {__version__}")
        root.configure(background=C["bg"])
        self.start_w, self.open_h = map(int, (load_size() or f"{px(620)}x{px(640)}").split("x"))
        area = monitor()
        self.max_h = (area[3] if area else root.winfo_screenheight() - px(40)) - px(40)  # less the title bar
        self.open_h = min(self.open_h, self.max_h)
        root.geometry(f"{self.start_w}x{self.open_h}" + (  # centered, where the monitor is known
            f"+{area[0] + max(area[2] - self.start_w, 0) // 2}+{area[1] + (self.max_h - self.open_h) // 2}"
            if area else ""))
        root.iconphoto(True, tk.PhotoImage(data=ICONS["app@64"]))

        # status bar
        bar = ttk.Frame(root, padding=(px(16), px(14), px(14), px(12)))
        bar.pack(fill="x")
        self.dots = {k: dot(px(10), C[k]) for k in ("off", "accent", "ok", "danger")}
        self.dot = ttk.Label(bar)
        self.dot.pack(side="left", padx=(0, px(10)))
        head = ttk.Frame(bar)
        head.pack(side="left")
        self.status = ttk.Label(head, font=self.fonts[0])
        self.status.pack(anchor="w")
        self.detail = ttk.Label(head, style="Muted.TLabel")
        self.detail.pack(anchor="w")
        self.button(bar, "About", "about", self.about, "TButton").pack(side="right")
        self.update_link = ttk.Label(bar, style="Link.TLabel", cursor="hand2")
        self.update_link.bind("<Button-1>", lambda e: webbrowser.open(REPO + "/releases/latest"))

        body = ttk.Frame(root, padding=(px(14), 0, px(14), px(14)))
        body.pack(fill="both", expand=True)

        # connection card
        self.card = card = ttk.Frame(body, style="Panel.TFrame", padding=px(16))
        card.pack(fill="x")
        card.columnconfigure(1, weight=1)
        self.server, self.user, self.password = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.remember = tk.BooleanVar()
        self.looked = self.saved = None  # (host, port, user) last looked up in the keyring; the same once found there
        self.filled = False  # the password field holds the saved password
        self.combo = ttk.Combobox(card, textvariable=self.server, values=[h for h, _ in self.servers])
        self.combo.bind("<<ComboboxSelected>>",
                        lambda e: (self.user.set(dict(self.servers)[self.server.get()]), self.lookup()))
        secret_row = ttk.Frame(card, style="Panel.TFrame")  # the password and its Show link
        self.fields = [self.combo, ttk.Entry(card, textvariable=self.user),
                       ttk.Entry(secret_row, textvariable=self.password, show="•")]
        self.fields[2].pack(side="left", fill="x", expand=True)
        self.eye = ttk.Label(secret_row, text="Show", style="PanelLink.TLabel", cursor="hand2")
        self.eye.pack(side="left", padx=(px(10), 0))
        self.eye.bind("<Button-1>", lambda e: self.state == "idle" and self.reveal(self.fields[2].cget("show") != ""))
        for row, (label, w) in enumerate(zip(["Server", "Username", "Password"], self.fields)):
            ttk.Label(card, text=label, style="PanelMuted.TLabel").grid(row=row, column=0, sticky="w",
                                                                        padx=(0, px(12)), pady=px(3))
            (secret_row if row == 2 else w).grid(row=row, column=1, sticky="ew", pady=px(3))
        for cls in ("TEntry", "TCombobox"):  # the dialogs' fields too
            root.bind_class(cls, "<Button-3>", self.edit_menu)
        self.menu = tk.Menu(root, tearoff=False)
        for w in self.fields[:2]:
            w.bind("<FocusOut>", lambda e: self.lookup())
        for v in (self.server, self.user):
            v.trace_add("write", lambda *a: self.changed())
        keep = ttk.Frame(card, style="Panel.TFrame")
        self.keep_box = ttk.Checkbutton(keep, text="Remember password in the keyring", variable=self.remember,
                                        style="Panel.TCheckbutton")
        self.keep_box.pack(side="left")
        self.forget_link = ttk.Label(keep, text="Forget saved password", style="PanelLink.TLabel", cursor="hand2")
        self.forget_link.bind("<Button-1>", lambda e: self.state == "idle" and self.saved and self.forget(self.saved))
        if KEYRING:
            keep.grid(row=3, column=1, sticky="ew", pady=(px(3), 0))
        else:  # say why there is no box
            ttk.Label(card, style="PanelMuted.TLabel",
                      text="Run this window as your user to remember the password." if os.geteuid() == 0 else
                      "Install secret-tool (libsecret-tools) to remember the password.").grid(
                row=3, column=1, sticky="w", pady=(px(3), 0))
        self.reconnect = tk.BooleanVar(value=load_flag("reconnect"))
        self.reconnect_box = ttk.Checkbutton(card, text="Reconnect when the tunnel drops", variable=self.reconnect,
                                             style="Panel.TCheckbutton")
        self.reconnect_box.grid(row=4, column=1, sticky="w", pady=(px(3), 0))
        self.two_factor = tk.BooleanVar(value=load_flag("twofactor"))
        self.two_factor_box = ttk.Checkbutton(card, text="Ask for a two-factor code after connecting",
                                              variable=self.two_factor, style="Panel.TCheckbutton")
        self.two_factor_box.grid(row=5, column=1, sticky="w", pady=(px(3), 0))
        self.tray = tk.BooleanVar(value=bool(AppIndicator) and load_flag("tray"))
        if AppIndicator:
            ttk.Checkbutton(card, text="Show a tray icon and minimize to it", variable=self.tray,
                            command=self.show_tray, style="Panel.TCheckbutton").grid(
                row=6, column=1, sticky="w", pady=(px(3), 0))
            self.start_tray()
        actions = ttk.Frame(card, style="Panel.TFrame")
        actions.grid(row=7, column=0, columnspan=2, sticky="ew", pady=(px(14), 0))
        self.hint = ttk.Label(actions, text="Server is host:port, the port defaults to 443.", style="PanelMuted.TLabel")
        self.icons = {k: self.icon(k) for k in ("connect", "disconnect")}
        self.action = ttk.Button(actions, compound="left", command=self.toggle)
        self.action.pack(side="right")
        self.minimize = ttk.Button(actions, text="Minimize",
                                   command=lambda: root.withdraw() if self.in_tray() else root.iconify())
        self.spinner = ttk.Progressbar(actions, mode="indeterminate", length=px(90))

        # statistics, shown while connected: one tile each, a value and two lines of detail
        self.stats, self.stat = ttk.Frame(body), []
        for col, name in enumerate(("Connected for", "Sent", "Received", "Latency")):
            self.stats.columnconfigure(col, weight=1, uniform="stat")
            tile = ttk.Frame(self.stats, style="Panel.TFrame", padding=(px(12), px(10)))
            tile.grid(row=0, column=col, sticky="nsew", padx=(px(8) if col else 0, 0))
            ttk.Label(tile, text=name, style="PanelMuted.TLabel").pack(anchor="w")
            labels = [ttk.Label(tile, style="Panel.TLabel", font=self.fonts[0]),
                      ttk.Label(tile, style="PanelMuted.TLabel"), ttk.Label(tile, style="PanelMuted.TLabel")]
            for w in labels:
                w.pack(anchor="w")
            self.stat.append(labels)

        # client output, closed until asked for or until something fails
        foot = ttk.Frame(body)
        foot.pack(fill="x", pady=(px(10), 0))
        self.details = ttk.Button(foot, command=lambda: self.show_details(not self.log.winfo_manager()))
        self.details.pack(side="left")
        self.log = log = ttk.Frame(body, style="Panel.TFrame")
        self.text = tk.Text(log, font="TkFixedFont", height=8, wrap="word", state="disabled", relief="flat",
                            background=C["surface"], foreground=C["ink"], selectbackground=C["select"],
                            selectforeground=C["ink"], inactiveselectbackground=C["select"],
                            highlightthickness=0, padx=px(12), pady=px(10))
        self.text.tag_configure("muted", foreground=C["muted"])
        sb = ttk.Scrollbar(log, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.text.pack(fill="both", expand=True)

        if self.servers:
            self.server.set(self.servers[0][0])
            self.user.set(self.servers[0][1])
        self.set_state("idle", "Not connected", detail="Choose a server, enter your password and press Connect.")
        self.show_details(False)
        self.lookup()
        for key in ("<Return>", "<KP_Enter>"):
            root.bind(key, lambda e: self.state == "idle" and self.toggle())
        root.protocol("WM_DELETE_WINDOW", self.quit)
        root.bind("<Unmap>", lambda e: e.widget is root and root.after(100, self.hide))
        self.poll()
        self.check_update()
        (self.fields[2] if self.servers else self.combo).focus_set()

    def icon(self, key):
        """(normal, disabled) images, with room on the right so the label does not touch the icon."""
        pair = []
        for tag in ("", "_off"):
            data = ICONS.get(f"{key}{tag}@{self.icon_size}")
            if data is None:
                pair.append(pair[0]); continue
            src = tk.PhotoImage(data=data)
            img = tk.PhotoImage(width=src.width() + self.px(8), height=src.height())
            img.tk.call(img, "copy", src)
            self.images += [src, img]
            pair.append(img)
        return pair

    def button(self, parent, text, key, fn, style):
        on, off = self.icon(key)
        return ttk.Button(parent, text=text, image=(on, "disabled", off), compound="left", command=fn, style=style)

    def start_tray(self):
        """GTK runs in its own thread; menu clicks come back to Tk through the event queue."""
        self.tmp = tempfile.TemporaryDirectory()  # the indicator takes its icon from a file
        png = os.path.join(self.tmp.name, "secuextender.png")
        with open(png, "wb") as f:
            f.write(base64.b64decode(ICONS["app@64"]))
        self.tray_icons = {}
        for key in self.dots:  # one icon for each colour of the status dot
            self.tray_icons[key] = os.path.join(self.tmp.name, f"secuextender-{key}.png")
            badge(C[key]).write(self.tray_icons[key], format="png")
        self.indicator = AppIndicator.Indicator.new("secuextender-gui", png,
                                                    AppIndicator.IndicatorCategory.APPLICATION_STATUS)
        menu = Gtk.Menu()
        self.tray_status = Gtk.MenuItem(label="", sensitive=False)
        self.tray_action = Gtk.MenuItem(label="Connect")
        self.tray_action.connect("activate", lambda _: self.events.put(self.tray_toggle))
        show = Gtk.MenuItem(label="Show window")
        show.connect("activate", lambda _: self.events.put(self.show))
        leave = Gtk.MenuItem(label="Quit")
        leave.connect("activate", lambda _: self.events.put(self.quit))
        for item in (self.tray_status, self.tray_action, show, Gtk.SeparatorMenuItem(), leave):
            menu.append(item)
        menu.show_all()
        self.indicator.set_menu(menu)
        self.indicator.set_secondary_activate_target(show)  # middle click
        self.show_tray()
        threading.Thread(target=Gtk.main, daemon=True).start()

    def show_tray(self):
        status = AppIndicator.IndicatorStatus
        GLib.idle_add(self.indicator.set_status, status.ACTIVE if self.tray.get() else status.PASSIVE)

    def in_tray(self):
        """The icon is on and a tray is showing it; without a tray a hidden window could not come back."""
        return self.tray.get() and self.indicator.get_property("connected")

    def hide(self):
        if self.in_tray() and self.root.state() == "iconic":  # minimized: leave the taskbar too
            self.root.withdraw()

    def show(self):
        if not self.root.tk.call("focus", "-displayof", "."):  # not in use: some desktops bring a minimized
            self.root.geometry(self.root.geometry())           # window back only if it is mapped again, and
            self.root.withdraw()                               # this keeps it where it was
        self.root.deiconify()
        self.root.lift()

    def reveal(self, on):
        self.fields[2].configure(show="" if on else "•")
        self.eye.configure(text="Hide" if on else "Show")

    def edit_menu(self, e):
        """Right click on a field: Tk gives its fields no menu of their own."""
        w = e.widget
        if w.instate(["disabled"]):
            return
        w.focus_set()
        masked = w is self.fields[2] and w.cget("show") != ""
        self.menu.delete(0, "end")
        for label in ("Cut", "Copy", "Paste"):
            self.menu.add_command(label=label, command=lambda label=label: w.event_generate(f"<<{label}>>"),
                                  state="disabled" if masked and label != "Paste" else "normal")
        self.menu.add_command(label="Select all", command=lambda: w.selection_range(0, "end"))
        self.menu.tk_popup(e.x_root, e.y_root)

    def tray_toggle(self):
        if self.proc:
            self.stop()
        elif self.state == "idle":
            self.show()  # the certificate, the authorization and any error appear in the window
            self.toggle()

    def poll(self):  # worker threads hand callbacks to the Tk thread through this queue
        while not self.events.empty():
            self.events.get()()
        self.root.after(100, self.poll)

    def show_details(self, on):
        """Open or close the client output. Closed, the window is as tall as what it shows."""
        if on and not self.log.winfo_manager():
            self.log.pack(fill="both", expand=True, pady=(self.px(10), 0))
            self.root.geometry(f"{self.width()}x{self.open_h}")
        elif not on and self.log.winfo_manager():
            self.open_h = self.root.winfo_height()
            self.log.pack_forget()
        self.details.config(text="Hide details" if on else "Show details")
        self.root.resizable(True, on)
        self.root.minsize(self.px(480), min(self.px(540), self.max_h) if on else 1)
        self.fit()

    def width(self):
        return self.root.winfo_width() if self.root.winfo_ismapped() else self.start_w

    def fit(self):
        if not self.log.winfo_manager():
            self.root.update_idletasks()
            self.root.geometry(f"{self.width()}x{self.root.winfo_reqheight()}")

    def set_state(self, state, msg, style="Muted.TLabel", detail=""):
        """idle: form editable, Connect. busy: everything locked, spinner. connected: Disconnect."""
        self.state = state
        if state != "idle":  # a password in use does not stay readable
            self.reveal(False)
        for w in self.fields + [self.keep_box, self.reconnect_box, self.two_factor_box]:
            w.state(["!disabled"] if state == "idle" else ["disabled"])
        self.show_forget()
        key, text, bstyle = (("disconnect", "Disconnect", "Danger.TButton") if state == "connected" or self.stopping
                             else ("connect", "Connect", "Accent.TButton"))
        on, off = self.icons[key]
        self.action.configure(text=text, image=(on, "disabled", off), style=bstyle)
        self.action.state(["disabled"] if state == "busy" else ["!disabled"])
        if state == "idle":  # only while the server can be edited: beside it, a wide font would clip the buttons
            self.hint.pack(side="left")
        else:
            self.hint.pack_forget()
        if state == "connected":  # not every desktop puts a minimize button on the title bar
            self.minimize.pack(side="right", padx=(0, self.px(8)))
        else:
            self.minimize.pack_forget()
            self.stats.pack_forget()
        if state == "busy":
            self.spinner.pack(side="right", padx=(0, self.px(12)))
            self.spinner.start(12)
        else:
            self.spinner.stop()
            self.spinner.pack_forget()
        self.root.config(cursor="watch" if state == "busy" else "")
        self.status.config(text=msg, style=style)
        self.detail.config(text=detail)
        color = "accent" if state == "busy" else {"Online.TLabel": "ok", "Error.TLabel": "danger"}.get(style, "off")
        self.dot.config(image=self.dots[color])
        self.fit()
        if AppIndicator:
            GLib.idle_add(self.tray_status.set_label, f"{msg}: {detail}" if state == "connected" else msg)
            GLib.idle_add(self.tray_action.set_label, text)
            GLib.idle_add(self.tray_action.set_sensitive, state != "busy")
            GLib.idle_add(self.indicator.set_icon_full, self.tray_icons[color], msg)

    def write(self, text, tag=()):
        self.text.configure(state="normal")
        self.text.insert("end", text, tag)
        self.text.see("end")
        self.text.configure(state="disabled")

    def clear(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")

    # ---- connection ----

    def toggle(self):
        if self.proc:
            self.stop()
            return
        server, user = self.server.get().strip(), self.user.get().strip()
        if not server or not user:
            self.set_state("idle", "Not connected", "Error.TLabel", "Enter the server and the username.")
            return
        self.clear()
        self.set_state("busy", "Connecting", detail=f"Contacting {server}")
        threading.Thread(target=self.check_certificate, args=(server, user), daemon=True).start()

    def check_certificate(self, server, user):
        host, port = split_server(server)
        try:
            fp = fingerprint(host, port)
        except (OSError, ValueError) as e:
            self.events.put(lambda e=e: (self.write(f"{server}: {e}\n"), self.show_details(True),
                                     self.set_state("idle", "Cannot reach the server", "Error.TLabel", server)))
            return
        self.events.put(lambda: self.start(server, user, fp))

    def start(self, server, user, fp):
        if self.pins.get(server) != fp:  # the first connection, or the certificate is not the one accepted then
            if not self.confirm_certificate(server, fp):
                self.set_state("idle", "Not connected")
                return
            self.pins[server] = fp
        host, port = split_server(server)
        cmd = [sys.executable, "-u", CLIENT, host, str(port), user, "--pin", fp, "--password-stdin"]
        if self.reconnect.get():
            cmd.append("--reconnect")
        if self.two_factor.get():
            cmd.append("--two-factor")
        cmd += ["--stats", "2"]
        if os.geteuid():
            cmd.insert(0, "pkexec")
            self.write("Waiting for authorization: the client needs root for the tun interface and the routes.\n",
                       "muted")
        try:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, text=True)
            self.proc.stdin.write(self.password.get() + "\n")
            self.proc.stdin.flush()
        except OSError as e:
            self.proc = None
            self.write(f"Cannot start the client: {e}\n")
            self.show_details(True)
            self.set_state("idle", "pkexec not found" if isinstance(e, FileNotFoundError) else "Not connected",
                           "Error.TLabel")
            return
        self.set_state("busy", "Connecting", detail=server)
        threading.Thread(target=self.read_output, args=(self.proc, server, user), daemon=True).start()

    def read_output(self, proc, server, user):
        ip = ""
        for line in proc.stdout:
            if line.startswith("stats: "):
                self.events.put(lambda line=line: self.show_stats(line))
                continue
            self.events.put(lambda line=line: self.write(line))
            if m := re.match(r"tunnel: ip (\S+)", line):
                ip = m.group(1)
            if m := re.match(r"connected on (\S+?),", line):
                self.events.put(lambda dev=m.group(1), ip=ip: self.connected(server, user, f"{dev}  ·  {ip}"))
            if line.startswith("reconnecting in"):
                self.events.put(lambda: self.reconnecting(server))
            if line.startswith("two-factor code required"):  # outside poll(): the output keeps coming meanwhile
                self.events.put(lambda: self.root.after(0, self.ask_code))
        code = proc.wait()
        self.events.put(lambda: self.finished(code))

    def connected(self, server, user, detail):
        if self.stopping:
            return
        again, self.online = self.online, True
        self.set_state("connected", "Connected", "Online.TLabel", f"{server}  ·  {detail}")
        self.root.title(f"Connected to {server} - {NAME}")  # what the taskbar shows while minimized
        if again:  # reconnected: the server and the password are saved already
            return
        self.servers = [(server, user)] + [s for s in self.servers if s[0] != server]
        self.combo["values"] = [h for h, _ in self.servers]
        try:
            self.save()
        except OSError as e:
            self.write(f"Cannot save {CONFIG}: {e}\n")
        key = split_server(server) + (user,)
        if KEYRING and self.remember.get():  # only now: a password that failed to log in is never saved
            self.keyring("store", key, lambda ok, err: self.kept(key, ok, err), self.password.get())
        elif KEYRING and self.saved == key:  # the box was unchecked
            self.forget(key)

    def show_stats(self, line):
        m = re.match(r"stats: up (\S+), sent (\d+ packets) (\S+ \S+) (\S+ \S+/s), received (\d+ packets) (\S+ \S+) (\S+ \S+/s), "
                     r"latency (\d+ ms), (\d+ retransmissions)", line)
        if not m or self.state != "connected":
            return
        up, sent, sent_bytes, sent_rate, got, got_bytes, got_rate, latency, retrans = m.groups()
        values = (up, "", ""), (sent_bytes, sent, sent_rate), (got_bytes, got, got_rate), (latency, retrans, "")
        for labels, texts in zip(self.stat, values):
            for w, text in zip(labels, texts):
                w.config(text=text)
        if not self.stats.winfo_manager():
            self.stats.pack(fill="x", pady=(self.px(10), 0), after=self.card)
            self.fit()

    def reconnecting(self, server):
        if not self.stopping:
            self.set_state("connected", "Reconnecting", "Error.TLabel", f"The connection to {server} was lost.")
            self.root.title(f"Reconnecting to {server} - {NAME}")

    def stop(self):
        if not self.stopping:
            self.stopping = True
            self.set_state("busy", "Disconnecting")
            self.proc.stdin.close()  # the client logs out and exits when its stdin closes

    def finished(self, code):
        was_online, asked, self.proc, self.online, self.stopping = self.online, self.stopping, None, False, False
        self.root.title(f"{NAME} {__version__}")
        if was_online and not asked:  # the tunnel dropped while the window may be minimized: show it
            self.show_details(True)
            self.set_state("idle", "Connection lost", "Error.TLabel", "The details below say why.")
            self.show()
        elif was_online:
            self.set_state("idle", "Disconnected")
        elif code in (126, 127) and os.geteuid():
            self.set_state("idle", "Not authorized", "Error.TLabel", "Authorization was refused or cancelled.")
        else:
            self.show_details(True)
            self.set_state("idle", "Connection failed", "Error.TLabel", "The details below say why.")
        if self.closing:
            self.close()

    def save(self):
        height = self.root.winfo_height() if self.log.winfo_manager() else self.open_h  # the height with details open
        save_servers(self.servers, self.pins, self.reconnect.get(), f"{self.root.winfo_width()}x{height}", self.tray.get(),
                     self.two_factor.get())

    def close(self):
        try:
            self.save()  # keeps the window size for the next start
        except OSError:
            pass
        self.root.destroy()

    def quit(self):
        if not self.proc:
            self.close()
        else:
            self.closing = True
            self.stop()

    # ---- keyring ----

    def key(self):
        return split_server(self.server.get().strip()) + (self.user.get().strip(),)

    def keyring(self, action, key, done, password=""):
        """secret() in a worker thread, since a locked keyring makes secret-tool wait for its unlock prompt."""
        def work():
            ok, out = secret(action, key, password)
            self.events.put(lambda: done(ok, out))
        threading.Thread(target=work, daemon=True).start()

    def changed(self):
        """Server or username edited: what the keyring said was about the previous ones."""
        if self.looked and self.key() != self.looked:
            if self.filled:  # the password saved for another server or username: never send it here
                self.password.set("")
            if self.saved:  # the box showed what the keyring held; a box the user ticked stays ticked
                self.remember.set(False)
            self.looked = self.saved = None
            self.filled = False
            self.show_forget()

    def lookup(self):
        """Ask the keyring for the password saved for the server and username shown."""
        key = self.key()
        if KEYRING and self.state == "idle" and key[0] and key[2] and key != self.looked:
            self.looked = key
            self.keyring("lookup", key, lambda ok, pw: self.found(key, ok, pw))

    def found(self, key, ok, pw):
        if key != self.looked:  # the fields changed meanwhile
            return
        if self.state != "idle":  # Connect was pressed meanwhile: leave that connection alone, look again later
            self.looked = None
            return
        if not ok or not pw:  # nothing saved, or no keyring
            return
        self.saved = key
        self.remember.set(True)
        if not self.password.get():
            self.password.set(pw)
            self.filled = True
        self.show_forget()

    def kept(self, key, ok, err):
        if not ok:
            self.write(f"Cannot save the password in the keyring: {err}\n")
            return
        if key == self.key():
            self.looked = self.saved = key
            self.filled = True
            self.show_forget()
        self.write("Password saved in the keyring.\n", "muted")

    def forget(self, key):
        def done(ok, err):
            if not ok:
                self.write(f"Cannot remove the password from the keyring: {err}\n")
                return
            if key == self.saved:
                if self.filled and self.state == "idle":  # otherwise filled stays set, so changed() still clears it
                    self.password.set("")
                    self.filled = False
                self.saved = None
                self.remember.set(False)
                self.show_forget()
            self.write("Password removed from the keyring.\n", "muted")
        self.keyring("clear", key, done)

    def show_forget(self):
        if self.saved and self.state == "idle":
            self.forget_link.pack(side="right")
        else:
            self.forget_link.pack_forget()

    # ---- updates ----

    def check_update(self, done=None):
        """Ask GitHub for the latest release in the background; done() runs on the Tk thread afterwards."""
        def work():
            tag = latest_release()
            self.events.put(lambda: self.checked(tag, done))
        threading.Thread(target=work, daemon=True).start()

    def checked(self, tag, done):
        self.latest = tag
        if tag and newer(tag):
            self.update_link.config(text=f"Update available: {tag}")
            self.update_link.pack(side="right", padx=(0, self.px(14)))
        if done:
            done()

    def update_text(self):
        if self.latest is None:
            return "Could not reach GitHub to check for updates."
        if newer(self.latest):
            return f"Version {self.latest} is available."
        return "You have the latest version."

    # ---- dialogs ----

    def dialog(self, title):
        win = tk.Toplevel(self.root, background=C["bg"])
        win.title(title)
        win.transient(self.root)
        win.resizable(False, False)
        win.bind("<Escape>", lambda e: win.destroy())
        frm = ttk.Frame(win, padding=self.px(18))
        frm.pack(fill="both", expand=True)
        return win, frm

    def modal(self, win, focus):
        """Center win on the main window and keep the input until it closes."""
        win.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - win.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - win.winfo_reqheight()) // 3
        win.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        win.wait_visibility()
        win.grab_set()
        focus.focus_set()
        self.root.wait_window(win)

    def confirm_certificate(self, server, fp):
        px, ok = self.px, []
        win, frm = self.dialog("Check the certificate")
        if server in self.pins:
            ttk.Label(frm, wraplength=px(420), justify="left", style="Error.TLabel",
                      text=f"The certificate of {server} is not the one you accepted before. Unless the certificate "
                           "of the firewall was replaced, something between you and the firewall is answering "
                           "in its place.").pack(anchor="w", pady=(0, px(12)))
        ttk.Label(frm, wraplength=px(420), justify="left",
                  text=f"{server} presented the certificate below. Connect only if its SHA-256 fingerprint "
                       "matches the one of your firewall's certificate.").pack(anchor="w")
        pairs = ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)).upper()
        t = tk.Text(frm, font="TkFixedFont", height=2, width=47, wrap="none", relief="flat", background=C["surface"],
                    foreground=C["ink"], selectbackground=C["select"], highlightthickness=0, padx=px(12), pady=px(10))
        t.insert("1.0", pairs[:47] + "\n" + pairs[48:])  # 16 bytes per line
        t.configure(state="disabled")
        t.pack(fill="x", pady=(px(12), 0))

        def accept():
            ok.append(True)
            win.destroy()
        btns = ttk.Frame(frm)
        btns.pack(anchor="e", pady=(px(16), 0))
        cancel = ttk.Button(btns, text="Cancel", command=win.destroy)
        cancel.pack(side="left")
        ttk.Button(btns, text="Trust and connect", command=accept, style="Accent.TButton").pack(
            side="left", padx=(px(8), 0))
        self.modal(win, cancel)  # no Enter binding: trusting a certificate must be a deliberate click
        return bool(ok)

    def ask_code(self):
        """The firewall lets nothing through the tunnel until it has the two-factor code: hand it to the client."""
        if not self.proc or self.stopping or self.code_win and self.code_win.winfo_exists():
            return
        self.show()  # the client asks again after a reconnection, when the window may be in the tray
        px, code = self.px, tk.StringVar()
        self.code_win, frm = self.dialog("Two-factor code")
        ttk.Label(frm, wraplength=px(320), justify="left",
                  text="Enter the code from your authenticator app, or the one the firewall sent you.").pack(anchor="w")
        entry = ttk.Entry(frm, textvariable=code)
        entry.pack(fill="x", pady=(px(12), 0))

        def send():
            if not code.get().strip():
                return
            self.code_win.destroy()
            try:
                self.proc.stdin.write(code.get().strip() + "\n")
                self.proc.stdin.flush()
            except (AttributeError, OSError, ValueError):  # the client ended while the dialog was open
                pass
        btns = ttk.Frame(frm)
        btns.pack(anchor="e", pady=(px(16), 0))
        ttk.Button(btns, text="Cancel", command=self.code_win.destroy).pack(side="left")
        ttk.Button(btns, text="Send", command=send, style="Accent.TButton").pack(side="left", padx=(px(8), 0))
        for key in ("<Return>", "<KP_Enter>"):
            self.code_win.bind(key, lambda e: send())
        self.modal(self.code_win, entry)

    def copy(self, text):
        if AppIndicator:  # GTK leaves the text with the desktop's clipboard manager, so it outlives the window
            def keep():
                board = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
                board.set_text(text, -1)
                board.store()
            GLib.idle_add(keep)
        else:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)

    def about(self):
        px = self.px
        win, frm = self.dialog(f"About {NAME}")
        card = ttk.Frame(frm, style="Panel.TFrame", padding=px(16))
        card.pack(fill="x")
        logo = tk.PhotoImage(data=ICONS["app@64"])
        self.images.append(logo)
        ttk.Label(card, image=logo, style="Panel.TLabel").grid(row=0, column=0, rowspan=2, padx=(0, px(14)))
        ttk.Label(card, text=NAME, style="Title.TLabel").grid(row=0, column=1, sticky="sw")
        ttk.Label(card, text=f"Version {__version__}", style="PanelMuted.TLabel").grid(row=1, column=1, sticky="nw")
        ttk.Label(frm, wraplength=px(400), justify="left",
                  text="SSL VPN client for Zyxel firewalls (USG FLEX, ATP and VPN series) on Linux. "
                       "It speaks the same protocol as Zyxel SecuExtender.").pack(anchor="w", pady=(px(14), 0))

        row = ttk.Frame(frm)
        row.pack(fill="x", pady=(px(14), 0))
        status = ttk.Label(row, text=self.update_text(), style="Muted.TLabel")
        status.pack(side="left")
        check = ttk.Button(row, text="Check for updates")
        check.pack(side="right", padx=(px(12), 0))

        def checked():
            if status.winfo_exists():
                status.config(text=self.update_text())
                check.state(["!disabled"])

        def recheck():
            status.config(text="Checking...")
            check.state(["disabled"])
            self.check_update(checked)
        check.config(command=recheck)

        ttk.Separator(frm).pack(fill="x", pady=px(14))
        for line in ["Made by Alessandro Sgreccia (rainpwn). MIT License.",
                     "Thanks to Massimiliano Bernini for his ideas and testing.",
                     "Icons: Lucide (lucide.dev), ISC License.",
                     "Independent project, not affiliated with or endorsed by Zyxel."]:
            ttk.Label(frm, text=line, style="Muted.TLabel").pack(anchor="w")
        links = ttk.Frame(frm, style="Panel.TFrame", padding=(px(12), px(8)))
        links.pack(fill="x", pady=(px(14), 0))
        for i, (text, url) in enumerate([("Source code", REPO), ("Report a problem", REPO + "/issues"),
                                         ("Buy me a coffee", COFFEE)]):
            lbl = ttk.Label(links, text=text, style="PanelLink.TLabel", cursor="hand2")
            lbl.bind("<Button-1>", lambda e, url=url: webbrowser.open(url))
            lbl.pack(side="left", padx=(0 if i == 0 else px(16), 0))
        if os.path.dirname(CLIENT) == PACKAGE_DIR:
            ttk.Label(frm, wraplength=px(400), justify="left", style="Muted.TLabel",
                      text="To uninstall, run this command in a terminal. Saved servers stay in ~/SecuExtender.xml "
                           "and saved passwords in the keyring.").pack(anchor="w", pady=(px(14), 0))
            row = ttk.Frame(frm)
            row.pack(fill="x", pady=(px(6), 0))
            ttk.Label(row, text=UNINSTALL, font="TkFixedFont").pack(side="left")
            copy = ttk.Button(row, text="Copy", command=lambda: (self.copy(UNINSTALL), copy.config(text="Copied")))
            copy.pack(side="right", padx=(px(12), 0))
        close = ttk.Button(frm, text="Close", command=win.destroy, style="Accent.TButton")
        close.pack(anchor="e", pady=(px(16), 0))
        win.bind("<Return>", lambda e: win.destroy())
        self.modal(win, close)


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


# Icons: Lucide (lucide.dev, ISC license), rendered to PNG with 16 alpha levels; key@pixels, _off = disabled.
ICONS = {
    'connect@18': 'iVBORw0KGgoAAAANSUhEUgAAABIAAAASBAMAAACk4JNkAAAAMFBMVEX///////////////////////////////////////////////////////////////9Or7hAAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAHFJREFUeNpdzbEJAkEYROFvfyzgxCtgMTewAjmwBysxtjGxAQ8DY0uQu4s0cw0WBZ3oDbxhYG0BpKdDQyBpVKoJSjFNEMdXP56zEN3Jrc1mPLZskiCh+d2WQJ7g0s3bO1iVoVyrsRv2H7n3/8v4rUt4A3CMGYLIsb7XAAAAAElFTkSuQmCC',
    'connect@36': 'iVBORw0KGgoAAAANSUhEUgAAACQAAAAkBAMAAAATLoWrAAAAMFBMVEX///////////////////////////////////////////////////////////////9Or7hAAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAOZJREFUeNqtkbFqAkEYhL89JWdhyG26NEErW19DfAhTpgypQopgIaT0MSxtLOx9gcMXEKt0d9sEQkAmxe6tp0aIkL/ZYXb/+Wf+hXPV60DyfEBtcrjeeZwAYDIL1mQ16qD+nxIChwOgCfCY0Xq5SXnXa3h5pVgPoTFRJeM6oVFmmTvANCYu3KV6qgM/0YfD1EyE97rY/YmW9lRloqGtB/fqx81/+3O+i4IjLbrW3g71GamWVBRFIY33c9/8Hj68NACr9p1Jy/XA1f3Z6Zc9cl86lceBMnOS0ekv//hLYx7DNCswM5yvH8aMTBIVLC9WAAAAAElFTkSuQmCC',
    'connect_off@18': 'iVBORw0KGgoAAAANSUhEUgAAABIAAAASBAMAAACk4JNkAAAAMFBMVEWjrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLaXNI5fAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAHFJREFUeNpdzbEJAkEYROFvfyzgxCtgMTewAjmwBysxtjGxAQ8DY0uQu4s0cw0WBZ3oDbxhYG0BpKdDQyBpVKoJSjFNEMdXP56zEN3Jrc1mPLZskiCh+d2WQJ7g0s3bO1iVoVyrsRv2H7n3/8v4rUt4A3CMGYLIsb7XAAAAAElFTkSuQmCC',
    'connect_off@36': 'iVBORw0KGgoAAAANSUhEUgAAACQAAAAkBAMAAAATLoWrAAAAMFBMVEWjrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLaXNI5fAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAOZJREFUeNqtkbFqAkEYhL89JWdhyG26NEErW19DfAhTpgypQopgIaT0MSxtLOx9gcMXEKt0d9sEQkAmxe6tp0aIkL/ZYXb/+Wf+hXPV60DyfEBtcrjeeZwAYDIL1mQ16qD+nxIChwOgCfCY0Xq5SXnXa3h5pVgPoTFRJeM6oVFmmTvANCYu3KV6qgM/0YfD1EyE97rY/YmW9lRloqGtB/fqx81/+3O+i4IjLbrW3g71GamWVBRFIY33c9/8Hj68NACr9p1Jy/XA1f3Z6Zc9cl86lceBMnOS0ekv//hLYx7DNCswM5yvH8aMTBIVLC9WAAAAAElFTkSuQmCC',
    'disconnect@18': 'iVBORw0KGgoAAAANSUhEUgAAABIAAAASBAMAAACk4JNkAAAAMFBMVEW0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0IxjrKE+QAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAJRJREFUeNo1jrsKwkAURM/uFUwlW1lZbG0haSUk+iU+Klu/Sez9BAWxTBMLEUQJauejWCyiYCw2TjPDGQYGKoXemuPAKQC5NWY5APE2KXy56OuD8SyjN9UAm5atlqZzvRuQ+TLUzzOQlC8xbQvqOMiHI4C6k8fH+ETsAFCprb0BdJmtu3sAguL0tQASXSa7FQDyv/oDkqsm6ivbiW4AAAAASUVORK5CYII=',
    'disconnect@36': 'iVBORw0KGgoAAAANSUhEUgAAACQAAAAkBAMAAAATLoWrAAAAMFBMVEW0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0Ixi0IxjrKE+QAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAQlJREFUeNqFkrFOwzAQhv8kSoQFSFlZUDbUrU/QZ8hTZIVHMRVC6nTte4DEiMQAO0Ko4gHM1NZF9c+Q1LG99DZ//u98d7+B09GhCE5ZvYN6XecjKZ/eWjz+hilC7q6cDYiiM/ymDkVmPiFjkQWEHwG6pR54HjW1XVZtkgjFl6i8BjKzDus726Ox1na10Tir35HIhL588dUAYhZ+ng4z3gGKPM6j+GBcA0D8PELyp7/zIvIwxU0DdL7HBfcozDhxSQuhngVLuKCG4t64qUfXrgZkeCBAihxFOKcGIOHSy2FRmyPI8besdGr5ZW+Eji2dTxJLD3QmsfReYksrZ1E+f7YhogayOvljp+MfQeqRL4kjiO8AAAAASUVORK5CYII=',
    'disconnect_off@18': 'iVBORw0KGgoAAAANSUhEUgAAABIAAAASBAMAAACk4JNkAAAAMFBMVEWjrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLaXNI5fAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAJJJREFUeNo1jjsKwkAYhL/dXzCVbGVjsyeQtBoSPYmPytYzib1HUBDs0mghgihB7XwUi0UUjMUm08zwDQMDpUJvzXHgFIDcG7MMgHiX5L5c9PXRlIzeVANsWtXStG8PAzJfhvK6AEnxFtO1oE6DbDgCqDt5fo1PxA4AldraB0AX23XnAECQn38WQKLrZL8CQKqrf5/GJwysL6CZAAAAAElFTkSuQmCC',
    'disconnect_off@36': 'iVBORw0KGgoAAAANSUhEUgAAACQAAAAkBAMAAAATLoWrAAAAMFBMVEWjrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLajrLaXNI5fAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAQlJREFUeNqFkrFOwzAQhv8kSoQFSFlZUDbUrU/QZ8hTZIVHMRVC6nTte4DEiMQAO0Ko4gHM1NZF9c+Q1LG99DZ//u98d7+B09GhCE5ZvYN6XecjKZ/eWjz+hilC7q6cDYiiM/ymDkVmPiFjkQWEHwG6pR54HjW1XVZtkgjFl6i8BjKzDus726Ox1na10Tir35HIhL588dUAYhZ+ng4z3gGKPM6j+GBcA0D8PELyp7/zIvIwxU0DdL7HBfcozDhxSQuhngVLuKCG4t64qUfXrgZkeCBAihxFOKcGIOHSy2FRmyPI8besdGr5ZW+Eji2dTxJLD3QmsfReYksrZ1E+f7YhogayOvljp+MfQeqRL4kjiO8AAAAASUVORK5CYII=',
    'about@18': 'iVBORw0KGgoAAAANSUhEUgAAABIAAAASBAMAAACk4JNkAAAAMFBMVEU7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlJ0E5tEAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAHlJREFUeNpNzrERwQAYQOHPn5O0VNpswARSSOvOCKk0GqqsYCKdDZRa4c4AnNRCoZDmle+9BLHonmBy/bx3kFwP5eY9w/yM5Z3BZeTHrGVPsY30CE6VaQXSV+Q3aroIWEPcch5EF82KMcNG1lJTbHvmf6138L8iyhxfrUIoRvW6jHMAAAAASUVORK5CYII=',
    'about@36': 'iVBORw0KGgoAAAANSUhEUgAAACQAAAAkBAMAAAATLoWrAAAAMFBMVEU7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlI7RlJ0E5tEAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAR9JREFUeNp1kj1LA0EURc++YAIJ4mKZakR/QLC1sEiljTbWprXyH5haENKIWEawN2CtthYW9hbZzjbgRyTBuRabyY5s8poZzrw7cO97UKrK7Nw6ateG/x4uJOm5FZE7SZImbo7OpLfr8wfpPZCmdJtCsi/d5CR50n1+29E0BaCun9DfUx+ArjoBVTUGsKIJenJAXQOAagegoT6wKwdw+p1LPjAOJ1kh9IMVYPhJIeTgF0yvsdtVOTOyGHkKNBN6nCWMADi5AkCkFhRufjOROx0pz4CReVz8vZGZZyNG62Tms80YbfvMGFQBSBMAOtPC9vFXsL0wnEo5wjjoWh40jfI4FgyNpnSZQrI3Hy10wwKMy2vSWrJMSVi59trLI8vqD/THi9bfzdt1AAAAAElFTkSuQmCC',
    'app@64': 'iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEUVZcAVZcAVZcAVZcAVZcAVZcAVZcAVZcAVZcAVZcAVZcAVZcAVZcAVZcAVZcAVZcC+ZqBeAAAAEHRSTlMAESIzRFVmd4iZqrvM3e7/dpUBFQAAAjBJREFUeNrNlT9oFEEYxd/t5aInFlscFlZbWCiIpNAiKIiIhSDJ+qeyMNurKHaKKCJYGsGQxiIiaJvCxkoUxU5PhBgQ4YIoYrUBSdC72/1Z7Nzu7GZ306Rwum/e2zdv55t5I231OHSmHj8Mz+vwVgixX0OYBfhTjR8BgDdV+D7MuFOO7w2B71NAdK0Eds6HwNBzukA85+bRxonrL0fi2wH4cu+czbllFn8rSadMsZzhbTP1OSkvm/JBSpgxuBFtXErqtZTQBYieZpInewCD1GJI/PXFMdt158b7kNjNCOvuhv++khCcpGJ1A8HMOJsdkP+V0NiMcHO5+EVobbvUBl/STG6j7DEv+XVLtAPpYx1hXooflxMmHxqBpdVSk03wpQWIPGUmLUIb1tQGPskijOW0dvjTUjxlT1mEvqRHHWlppWIno0DqFAUSgjH9TFJRQI4kTH8GgSwBV1jHPsmEVvoLkmYZWkskVgaB5cCzFAxZGvvwxJL9a189r3hWHFhPl1hJG5yptqQoLXbCq2JTR3OOJA2lg0XCcSn7qMnIpewb72XVIgR5fBz6VnkUvuUJB+C33WaIcgHQ6NkJlNSvbcJ+svMkSZqGoeWp2SN3VaRtwI+svABczZtasCN6N1iNyKIyMvvd6pG3KEm6DQx8SWp1Sx+N8RAYnpZ2dYE4KH2uILo7GULFwzVKdOBnedgsjvC+Vx5HTcPoT1QG1n2AXxPVkda4GPLOrU29PWe3/LX/B6PQbjqetoazAAAAAElFTkSuQmCC',
}

if __name__ == "__main__":
    main()
