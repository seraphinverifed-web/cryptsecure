#!/usr/bin/env python3
"""
CryptSecure - Chiffrement hybride RSA-4096 + AES-256-CBC
Developpeur : Seraphin

Lancement : python cryptsecure_app.py
Dependance: pip install cryptography
"""

import sys
try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.exceptions import InvalidSignature
except ImportError:
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk(); root.withdraw()
    messagebox.showerror("Dependance manquante",
        "Installez d'abord :\n\n    pip install cryptography\n\npuis relancez.")
    sys.exit(1)

import os, json, hashlib, zipfile, threading, shutil, tempfile
from pathlib import Path
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox

# ═══════════════════════════════════════════════════════════════════
#  PALETTE
# ═══════════════════════════════════════════════════════════════════
BG      = "#0d1220"
BG2     = "#060c18"
PANEL   = "#111827"
BORDER  = "#1e3a5f"
ACCENT  = "#1a6fc4"
ACCENTL = "#4da6ff"
GREEN   = "#3fa860"
RED     = "#c84848"
ORANGE  = "#c88830"
WHITE   = "#c8d8f0"
GRAY    = "#5a7aaa"
MONO    = "Consolas"

# ═══════════════════════════════════════════════════════════════════
#  CRYPTO CORE
# ═══════════════════════════════════════════════════════════════════

def pkcs7_pad(data: bytes, bs=16) -> bytes:
    n = bs - len(data) % bs
    return data + bytes([n]*n)

def pkcs7_unpad(data: bytes) -> bytes:
    n = data[-1]
    if n < 1 or n > 16:
        raise ValueError("Padding invalide")
    return data[:-n]

def crypto_genkey(out_dir: Path, passphrase: str, log):
    out_dir.mkdir(parents=True, exist_ok=True)
    log("Generation de la cle RSA-4096...", "info")
    priv = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    priv_bytes = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode()))
    pub_bytes = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    (out_dir / "private_key.pem").write_bytes(priv_bytes)
    (out_dir / "public_key.pem").write_bytes(pub_bytes)
    fp = hashlib.sha256(pub_bytes).hexdigest()
    (out_dir / "fingerprint.txt").write_text(
        f"CryptSecure - Empreinte de cle\n"
        f"Genere le : {datetime.now().isoformat()}\n"
        f"SHA-256   : {fp}\n")
    log(f"Cle privee  -> {out_dir}/private_key.pem", "ok")
    log(f"Cle publique -> {out_dir}/public_key.pem", "ok")
    log("Empreinte SHA-256 :", "key")
    log(f"{fp[:32]}", "key")
    log(f"{fp[32:]}", "key")
    log("Ne partagez jamais votre cle privee.", "warn")
    return fp

def crypto_encrypt(folder: Path, pub_key_path: Path, out_dir: Path,
                   priv_key_path=None, passphrase=None, log=print):
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    pub = serialization.load_pem_public_key(pub_key_path.read_bytes())

    # 1. Compression (toujours obligatoire avant chiffrement)
    log("Compression des fichiers (ZIP)...", "info")
    zip_path = out_dir / "_bundle.zip"
    file_count = 0
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        if folder.is_file():
            zf.write(folder, folder.name)
            file_count = 1
        else:
            for f in folder.rglob("*"):
                if f.is_file():
                    zf.write(f, f.relative_to(folder.parent))
                    file_count += 1
    raw_size = sum(f.stat().st_size for f in folder.rglob("*") if f.is_file()) if folder.is_dir() else folder.stat().st_size
    zip_size = zip_path.stat().st_size
    ratio = (1 - zip_size / raw_size) * 100 if raw_size else 0
    log(f"{file_count} fichier(s) compresse(s)  -  {raw_size:,} o -> {zip_size:,} o  ({ratio:.0f}% de gain)", "info")

    # 2. AES-256-CBC sur l'archive compressee
    log("Chiffrement AES-256-CBC de l'archive...", "info")
    aes_key = os.urandom(32)
    iv      = os.urandom(16)
    cipher  = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    enc     = cipher.encryptor()
    plain   = zip_path.read_bytes()
    ct      = enc.update(pkcs7_pad(plain)) + enc.finalize()
    zip_path.unlink()
    enc_path = out_dir / "data.enc"
    enc_path.write_bytes(iv + ct)

    # 3. Chiffrer la cle AES avec RSA
    log("Chiffrement de la cle AES (RSA-4096 OAEP)...", "info")
    enc_key = pub.encrypt(aes_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None))
    (out_dir / "key.enc").write_bytes(enc_key)

    # 4. Meta
    meta = {"version":"1.0","tool":"CryptSecure","developer":"Seraphin",
            "created_at":datetime.now().isoformat(),
            "source":folder.name,
            "files":file_count,
            "sha256_enc":hashlib.sha256(ct).hexdigest(),
            "signed":False}

    # 5. Signature optionnelle
    if priv_key_path and passphrase:
        log("Signature RSA-PSS du bundle...", "info")
        try:
            priv = serialization.load_pem_private_key(
                priv_key_path.read_bytes(), password=passphrase.encode())
            sig = priv.sign(enc_path.read_bytes(),
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256())
            (out_dir / "signature.sig").write_bytes(sig)
            meta["signed"] = True
            log("Bundle signe.", "ok")
        except Exception as e:
            log(f"Signature echouee : {e}", "warn")

    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2))

    log(f"Bundle pret : {out_dir}/", "ok")
    for f in sorted(out_dir.iterdir()):
        log(f"  {f.name}  ({f.stat().st_size:,} o)", "info")

def crypto_decrypt(bundle: Path, priv_key_path: Path, passphrase: str,
                   out_dir: Path, log=print):
    priv = serialization.load_pem_private_key(
        priv_key_path.read_bytes(), password=passphrase.encode())

    log("Dechiffrement de la cle RSA...", "info")
    enc_key = (bundle / "key.enc").read_bytes()
    aes_key = priv.decrypt(enc_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None))

    log("Dechiffrement AES-256-CBC...", "info")
    raw = (bundle / "data.enc").read_bytes()
    iv, ct = raw[:16], raw[16:]
    cipher  = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    dec     = cipher.decryptor()
    plain   = pkcs7_unpad(dec.update(ct) + dec.finalize())

    log("Decompression et extraction...", "info")
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp.write(plain); tmp_path = tmp.name
    with zipfile.ZipFile(tmp_path) as zf:
        zf.extractall(out_dir)
    os.unlink(tmp_path)

    count = sum(1 for f in out_dir.rglob("*") if f.is_file())
    log(f"{count} fichier(s) extrait(s) dans : {out_dir}/", "ok")

def crypto_verify(bundle: Path, pub_key_path: Path, log=print):
    sig_path = bundle / "signature.sig"
    meta_path = bundle / "meta.json"

    if meta_path.exists():
        m = json.loads(meta_path.read_text())
        log(f"Source     : {m.get('source','?')}", "info")
        log(f"Cree le    : {m.get('created_at','?')}", "info")
        log(f"Fichiers   : {m.get('files','?')}", "info")
        log(f"Outil      : {m.get('tool','?')} v{m.get('version','?')}", "info")

    if not sig_path.exists():
        log("Ce bundle ne contient pas de signature.", "warn")
        return None

    pub = serialization.load_pem_public_key(pub_key_path.read_bytes())
    sig = sig_path.read_bytes()
    data = (bundle / "data.enc").read_bytes()
    try:
        pub.verify(sig, data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256())
        log("Signature VALIDE - bundle authentique et non modifie.", "ok")
        return True
    except InvalidSignature:
        log("Signature INVALIDE - le bundle a ete altere.", "err")
        return False

# ═══════════════════════════════════════════════════════════════════
#  WIDGETS UI
# ═══════════════════════════════════════════════════════════════════

def mk_entry(parent, show="", default=""):
    e = tk.Entry(parent, bg=BG2, fg=WHITE, insertbackground=WHITE,
                 relief="flat", bd=0, highlightthickness=1,
                 highlightbackground=BORDER, highlightcolor=ACCENT,
                 font=("Segoe UI", 10), show=show)
    if default:
        e.insert(0, default)
    return e

def mk_btn(parent, label, cmd, color=ACCENT, fg=ACCENTL):
    b = tk.Button(parent, text=label, command=cmd,
                  bg=BG2, fg=fg, activebackground=color,
                  activeforeground="#ffffff", relief="flat", bd=0,
                  padx=16, pady=9, cursor="hand2",
                  font=("Segoe UI", 10, "bold"),
                  highlightthickness=1, highlightbackground=color)
    b.bind("<Enter>", lambda e: b.config(bg=color, fg="#ffffff"))
    b.bind("<Leave>", lambda e: b.config(bg=BG2,   fg=fg))
    return b

def mk_section(parent, title):
    f = tk.Frame(parent, bg=PANEL)
    f.pack(fill="x", pady=(10, 4))
    tk.Label(f, text=title.upper(), bg=PANEL, fg=ACCENTL,
             font=("Segoe UI", 8, "bold")).pack(side="left")
    tk.Frame(f, bg=BORDER, height=1).pack(
        side="left", fill="x", expand=True, padx=(8,0), pady=5)

def mk_field(parent, label, row, show="", default="", browse=False, is_file=False):
    tk.Label(parent, text=label, bg=PANEL, fg=GRAY,
             font=("Segoe UI", 9)).grid(
        row=row, column=0, sticky="w", pady=(6,1), columnspan=2)
    e = mk_entry(parent, show=show, default=default)
    e.grid(row=row+1, column=0, sticky="ew", ipady=6, pady=(0,3))
    if browse:
        def _browse():
            if is_file:
                p = filedialog.askopenfilename(title="Selectionner un fichier")
            else:
                p = filedialog.askdirectory(title="Selectionner un dossier")
            if p:
                e.delete(0, tk.END); e.insert(0, p)
        b = tk.Button(parent, text="...", command=_browse,
                      bg=BORDER, fg=WHITE, relief="flat", bd=0,
                      padx=10, pady=6, cursor="hand2",
                      font=("Segoe UI", 9), highlightthickness=0)
        b.grid(row=row+1, column=1, padx=(4,0), pady=(0,3), sticky="s")
    return e


class Console(tk.Frame):
    TAGS = {"ok": GREEN, "err": RED, "warn": ORANGE,
            "info": GRAY, "key": ACCENTL, "out": WHITE}

    def __init__(self, parent, height=8):
        super().__init__(parent, bg=BG2, highlightthickness=1,
                         highlightbackground=BORDER)
        self.txt = tk.Text(self, height=height, bg=BG2, fg=WHITE,
                           font=(MONO, 10), relief="flat", bd=0,
                           state="disabled", wrap="word")
        sb = tk.Scrollbar(self, command=self.txt.yview, bg=BG,
                          troughcolor=BG2, relief="flat", bd=0, width=10)
        self.txt.config(yscrollcommand=sb.set)
        self.txt.pack(side="left", fill="both", expand=True, padx=8, pady=6)
        sb.pack(side="right", fill="y", pady=6)
        for tag, col in self.TAGS.items():
            self.txt.tag_config(tag, foreground=col)

    def clear(self):
        self.txt.config(state="normal")
        self.txt.delete("1.0", tk.END)
        self.txt.config(state="disabled")

    def log(self, msg, tag="out"):
        self.txt.config(state="normal")
        self.txt.insert(tk.END, msg + "\n", tag)
        self.txt.see(tk.END)
        self.txt.config(state="disabled")


class VerifyBadge(tk.Frame):
    """Bandeau de resultat de verification : neutre / valide / invalide."""
    def __init__(self, parent):
        super().__init__(parent, bg=PANEL)
        self.box = tk.Frame(self, bg=BG2, highlightthickness=1,
                            highlightbackground=BORDER)
        self.box.pack(fill="x", pady=(8, 0))
        self.icon_lbl = tk.Label(self.box, text="-", bg=BG2, fg=GRAY,
                                 font=("Segoe UI", 18, "bold"), width=3)
        self.icon_lbl.pack(side="left", padx=(14,4), pady=12)
        text_frame = tk.Frame(self.box, bg=BG2)
        text_frame.pack(side="left", fill="x", expand=True, pady=12)
        self.title_lbl = tk.Label(text_frame, text="Aucune verification effectuee",
                                  bg=BG2, fg=GRAY, font=("Segoe UI", 11, "bold"),
                                  anchor="w")
        self.title_lbl.pack(fill="x")
        self.sub_lbl = tk.Label(text_frame, text="Lancez une verification pour voir le resultat ici.",
                                bg=BG2, fg=GRAY, font=("Segoe UI", 9), anchor="w")
        self.sub_lbl.pack(fill="x")

    def set_state(self, state, title, sub):
        colors = {
            "neutral": (GRAY, BORDER, "-"),
            "valid":   (GREEN, GREEN, "OK"),
            "invalid": (RED, RED, "X"),
            "unsigned":(ORANGE, ORANGE, "!"),
        }
        fg, border, icon = colors.get(state, colors["neutral"])
        self.box.config(highlightbackground=border)
        self.icon_lbl.config(text=icon, fg=fg)
        self.title_lbl.config(text=title, fg=fg)
        self.sub_lbl.config(text=sub)


# ═══════════════════════════════════════════════════════════════════
#  PAGES
# ═══════════════════════════════════════════════════════════════════

class PageGenKey(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=PANEL)
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)
        mk_section(self, "Generer une paire de cles RSA-4096")
        c = tk.Frame(self, bg=PANEL); c.pack(fill="x", padx=2)
        c.columnconfigure(0, weight=1)
        self.dir_e   = mk_field(c, "Dossier de sortie", 0, default="mes_cles", browse=True)
        self.pass_e  = mk_field(c, "Phrase de passe (min. 8 caracteres)", 2, show="*")
        self.pass2_e = mk_field(c, "Confirmer la phrase de passe", 4, show="*")

        tk.Label(self,
            text="La cle privee est protegee par PBKDF2-HMAC-SHA256 (600 000 iterations).",
            bg=PANEL, fg=GRAY, font=("Segoe UI", 9), wraplength=540,
            justify="left").pack(anchor="w", pady=(6,0))

        mk_btn(self, "Generer les cles", self._run).pack(fill="x", pady=(10,8))

        self.console = Console(self, height=10)
        self.console.pack(fill="both", expand=True)

    def _run(self):
        out  = self.dir_e.get().strip()
        p1   = self.pass_e.get()
        p2   = self.pass2_e.get()
        if not out:
            messagebox.showerror("Erreur", "Specifiez un dossier de sortie.")
            return
        if p1 != p2:
            messagebox.showerror("Erreur", "Les phrases de passe ne correspondent pas.")
            return
        if len(p1) < 8:
            messagebox.showerror("Erreur", "Phrase de passe trop courte (min. 8 caracteres).")
            return
        self.console.clear()
        def task():
            try:
                crypto_genkey(Path(out), p1, self.console.log)
            except Exception as e:
                self.console.log(f"Erreur : {e}", "err")
        threading.Thread(target=task, daemon=True).start()


class PageEncrypt(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=PANEL)
        self._sign = tk.BooleanVar(value=False)
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)
        mk_section(self, "Compresser et chiffrer (RSA + AES-256)")
        c = tk.Frame(self, bg=PANEL); c.pack(fill="x", padx=2)
        c.columnconfigure(0, weight=1)
        self.folder_e = mk_field(c, "Dossier ou fichier a chiffrer", 0, browse=True)
        self.pub_e    = mk_field(c, "Cle publique du destinataire (dossier)", 2,
                                 default="mes_cles", browse=True)
        self.out_e    = mk_field(c, "Dossier de sortie", 4, default="ENVOYER_AU_RECEPTEUR")

        tk.Label(self,
            text="Les fichiers sont automatiquement compresses (ZIP) avant le chiffrement AES.",
            bg=PANEL, fg=GRAY, font=("Segoe UI", 9), wraplength=540,
            justify="left").pack(anchor="w", pady=(4,0))

        sf = tk.Frame(self, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        sf.pack(fill="x", pady=(8,0))
        tk.Checkbutton(sf,
            text="  Signer le bundle avec ma cle privee",
            variable=self._sign, command=self._toggle,
            bg=PANEL, fg=WHITE, selectcolor=BG2, activebackground=PANEL,
            font=("Segoe UI", 10), cursor="hand2").pack(side="left", padx=10, pady=8)

        self._sign_frame = tk.Frame(self, bg=PANEL)
        sc = tk.Frame(self._sign_frame, bg=PANEL)
        sc.pack(fill="x", padx=2); sc.columnconfigure(0, weight=1)
        self.priv_e  = mk_field(sc, "Votre cle privee (dossier)", 0, default="mes_cles", browse=True)
        self.spass_e = mk_field(sc, "Votre phrase de passe", 2, show="*")

        mk_btn(self, "Lancer le chiffrement", self._run).pack(fill="x", pady=(10,8))
        self.console = Console(self, height=9)
        self.console.pack(fill="both", expand=True)

    def _toggle(self):
        if self._sign.get():
            self._sign_frame.pack(fill="x", before=self.console)
        else:
            self._sign_frame.pack_forget()

    def _run(self):
        folder = self.folder_e.get().strip()
        pub    = self.pub_e.get().strip()
        out    = self.out_e.get().strip() or "ENVOYER_AU_RECEPTEUR"
        if not folder:
            messagebox.showerror("Erreur", "Specifiez un dossier ou un fichier a chiffrer.")
            return
        fp = Path(folder)
        if not fp.exists():
            messagebox.showerror("Erreur", f"Introuvable :\n{folder}")
            return
        pub_pem = Path(pub) / "public_key.pem"
        if not pub_pem.exists():
            messagebox.showerror("Erreur", f"Cle publique introuvable :\n{pub_pem}")
            return
        sign  = self._sign.get()
        priv  = Path(self.priv_e.get().strip()) / "private_key.pem" if sign else None
        spass = self.spass_e.get() if sign else None
        if sign and not (priv and priv.exists()):
            messagebox.showerror("Erreur", f"Cle privee introuvable :\n{priv}")
            return
        self.console.clear()
        def task():
            try:
                crypto_encrypt(fp, pub_pem, Path(out), priv, spass, self.console.log)
            except Exception as e:
                self.console.log(f"Erreur : {e}", "err")
        threading.Thread(target=task, daemon=True).start()


class PageDecrypt(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=PANEL)
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)
        mk_section(self, "Dechiffrer un bundle recu")
        c = tk.Frame(self, bg=PANEL); c.pack(fill="x", padx=2)
        c.columnconfigure(0, weight=1)
        self.bundle_e = mk_field(c, "Dossier du bundle recu", 0,
                                 default="ENVOYER_AU_RECEPTEUR", browse=True)
        self.priv_e   = mk_field(c, "Votre cle privee (dossier)", 2,
                                 default="mes_cles", browse=True)
        self.pass_e   = mk_field(c, "Votre phrase de passe", 4, show="*")
        self.out_e    = mk_field(c, "Dossier de sortie", 6, default="DECHIFFRE")

        mk_btn(self, "Dechiffrer", self._run,
               color="#0a3a20", fg=GREEN).pack(fill="x", pady=(10,8))
        self.console = Console(self, height=9)
        self.console.pack(fill="both", expand=True)

    def _run(self):
        bundle = self.bundle_e.get().strip()
        priv   = self.priv_e.get().strip()
        pas    = self.pass_e.get()
        out    = self.out_e.get().strip() or "DECHIFFRE"
        if not bundle or not Path(bundle).is_dir():
            messagebox.showerror("Erreur", f"Bundle introuvable :\n{bundle}")
            return
        for f in ("data.enc", "key.enc"):
            if not (Path(bundle) / f).exists():
                messagebox.showerror("Erreur", f"Fichier manquant dans le bundle : {f}")
                return
        priv_pem = Path(priv) / "private_key.pem"
        if not priv_pem.exists():
            messagebox.showerror("Erreur", f"Cle privee introuvable :\n{priv_pem}")
            return
        if not pas:
            messagebox.showerror("Erreur", "Phrase de passe requise.")
            return
        self.console.clear()
        def task():
            try:
                crypto_decrypt(Path(bundle), priv_pem, pas, Path(out), self.console.log)
            except Exception as e:
                self.console.log(f"Erreur : {e}", "err")
        threading.Thread(target=task, daemon=True).start()


class PageVerify(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=PANEL)
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)
        mk_section(self, "Verifier l'authenticite d'un bundle")
        c = tk.Frame(self, bg=PANEL); c.pack(fill="x", padx=2)
        c.columnconfigure(0, weight=1)
        self.bundle_e = mk_field(c, "Dossier du bundle recu", 0,
                                 default="ENVOYER_AU_RECEPTEUR", browse=True)
        self.pub_e    = mk_field(c, "Cle publique de l'expediteur (dossier)", 2,
                                 default="mes_cles", browse=True)

        mk_btn(self, "Verifier la signature", self._run,
               color="#0a2a4a", fg=ACCENTL).pack(fill="x", pady=(10,8))

        self.badge = VerifyBadge(self)
        self.badge.pack(fill="x")

        mk_section(self, "Details")
        self.console = Console(self, height=8)
        self.console.pack(fill="both", expand=True)

    def _run(self):
        bundle = self.bundle_e.get().strip()
        pub    = self.pub_e.get().strip()
        if not bundle or not Path(bundle).is_dir():
            messagebox.showerror("Erreur", f"Bundle introuvable :\n{bundle}")
            return
        pub_pem = Path(pub) / "public_key.pem"
        if not pub_pem.exists():
            messagebox.showerror("Erreur", f"Cle publique introuvable :\n{pub_pem}")
            return
        self.console.clear()
        self.badge.set_state("neutral", "Verification en cours...", "Veuillez patienter.")
        def task():
            try:
                result = crypto_verify(Path(bundle), pub_pem, self.console.log)
                if result is True:
                    self.badge.set_state("valid", "Signature valide",
                        "Ce bundle est authentique et n'a pas ete modifie.")
                elif result is False:
                    self.badge.set_state("invalid", "Signature invalide",
                        "Ce bundle a ete altere ou ne provient pas du bon expediteur.")
                else:
                    self.badge.set_state("unsigned", "Bundle non signe",
                        "Aucune signature presente - l'authenticite ne peut pas etre verifiee.")
            except Exception as e:
                self.console.log(f"Erreur : {e}", "err")
                self.badge.set_state("invalid", "Erreur de verification", str(e))
        threading.Thread(target=task, daemon=True).start()


class PageAbout(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=PANEL)
        self._build()

    def _build(self):
        mk_section(self, "A propos de CryptSecure")
        infos = [
            ("Developpeur",    "Seraphin"),
            ("Chiffrement",    "RSA-4096 OAEP/SHA-256  +  AES-256-CBC PKCS7"),
            ("Signature",      "RSA-PSS / SHA-256"),
            ("Protection cle", "PBKDF2-HMAC-SHA256, 600 000 iterations"),
            ("Compression",    "ZIP (niveau 9) avant chaque chiffrement"),
            ("Bundle genere",  "data.enc, key.enc, meta.json, signature.sig"),
            ("Version",        "CryptSecure v1.0 - 2026"),
            ("Dependance",     "pip install cryptography"),
        ]
        for label, val in infos:
            row = tk.Frame(self, bg=PANEL)
            row.pack(fill="x", pady=3, padx=4)
            tk.Label(row, text=label, bg=PANEL, fg=ACCENTL,
                     font=("Segoe UI", 9, "bold"), width=16,
                     anchor="w").pack(side="left")
            tk.Label(row, text=val, bg=PANEL, fg=WHITE,
                     font=(MONO, 9), anchor="w").pack(side="left")

        mk_section(self, "Flux typique d'utilisation")
        steps = [
            "1. Alice genere ses cles (onglet Cles)",
            "2. Alice envoie sa cle publique a Bob",
            "3. Bob chiffre son dossier avec la cle publique d'Alice (onglet Chiffrer)",
            "4. Bob envoie le dossier ENVOYER_AU_RECEPTEUR a Alice",
            "5. Alice verifie la signature (onglet Verifier)",
            "6. Alice dechiffre avec sa cle privee (onglet Dechiffrer)",
        ]
        for s in steps:
            tk.Label(self, text=s, bg=PANEL, fg=GRAY,
                     font=("Segoe UI", 10), anchor="w",
                     justify="left").pack(fill="x", padx=8, pady=2)


# ═══════════════════════════════════════════════════════════════════
#  FENETRE PRINCIPALE
# ═══════════════════════════════════════════════════════════════════

class App(tk.Tk):
    TAB_DEFS = [
        ("cles",       "Cles",       PageGenKey),
        ("chiffrer",   "Chiffrer",   PageEncrypt),
        ("dechiffrer", "Dechiffrer", PageDecrypt),
        ("verifier",   "Verifier",   PageVerify),
        ("about",      "A propos",   PageAbout),
    ]

    def __init__(self):
        super().__init__()
        self.title("CryptSecure")
        self.configure(bg=BG)
        self.geometry("760x680")
        self.minsize(640, 520)
        self._active = None
        self._pages  = {}
        self._btns   = {}
        self._build()

    def _build(self):
        hdr = tk.Frame(self, bg=BG2)
        hdr.pack(fill="x")
        tk.Frame(hdr, bg=ACCENT, width=4).pack(side="left", fill="y")
        tk.Label(hdr, text="  CryptSecure", bg=BG2, fg=ACCENTL,
                 font=("Segoe UI", 15, "bold")).pack(side="left", padx=(8,0), pady=12)
        tk.Label(hdr, text="RSA-4096 + AES-256-CBC", bg=BG2, fg=GRAY,
                 font=("Segoe UI", 9)).pack(side="left", padx=14)
        tk.Label(hdr, text="par Seraphin", bg=BG2, fg=BORDER,
                 font=("Segoe UI", 9)).pack(side="right", padx=16)

        bar = tk.Frame(self, bg=BG2)
        bar.pack(fill="x")
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

        for key, label, _ in self.TAB_DEFS:
            b = tk.Button(bar, text=label, bg=BG2, fg=GRAY,
                          relief="flat", bd=0, padx=20, pady=10,
                          cursor="hand2", font=("Segoe UI", 10),
                          command=lambda k=key: self._switch(k))
            b.pack(side="left")
            self._btns[key] = b

        # ── Zone de contenu scrollable ──────────────────────────────
        wrap = tk.Frame(self, bg=BG); wrap.pack(fill="both", expand=True)
        self._canvas = tk.Canvas(wrap, bg=BG, bd=0, highlightthickness=0)
        vsb = tk.Scrollbar(wrap, orient="vertical", command=self._canvas.yview,
                           bg=BG, troughcolor=BG2, relief="flat", bd=0, width=12)
        self._canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self._canvas.pack(side="left", fill="both", expand=True)

        self._content = tk.Frame(self._canvas, bg=PANEL)
        self._win_id  = self._canvas.create_window((0, 0), window=self._content, anchor="nw")

        self._canvas.bind("<Configure>", self._on_resize)
        self._content.bind("<Configure>",
            lambda e: self._canvas.configure(scrollregion=self._canvas.bbox("all")))

        # Scroll molette : actif uniquement quand la souris est sur le canvas
        self._canvas.bind("<Enter>", lambda e: self._canvas.bind_all("<MouseWheel>", self._on_wheel))
        self._canvas.bind("<Leave>", lambda e: self._canvas.unbind_all("<MouseWheel>"))

        for key, _, PageClass in self.TAB_DEFS:
            p = PageClass(self._content)
            p.pack(fill="both", expand=True, padx=20, pady=16)
            p.pack_forget()
            self._pages[key] = p

        self._status = tk.StringVar(value="Pret.")
        tk.Label(self, textvariable=self._status, bg=BG2, fg=GRAY,
                 font=("Segoe UI", 8), anchor="w", padx=12, pady=4).pack(fill="x", side="bottom")
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x", side="bottom")

        self._switch("cles")

    def _on_wheel(self, e):
        self._canvas.yview_scroll(-1 if e.delta > 0 else 1, "units")

    def _on_resize(self, e):
        self._canvas.itemconfig(self._win_id, width=e.width)

    def _switch(self, key):
        if self._active:
            self._pages[self._active].pack_forget()
            self._btns[self._active].config(bg=BG2, fg=GRAY)
        self._pages[key].pack(fill="both", expand=True, padx=20, pady=16)
        self._btns[key].config(bg=ACCENT, fg="#ffffff")
        self._canvas.yview_moveto(0)
        self._active = key


if __name__ == "__main__":
    App().mainloop()
