"""WordPress without its database: a disposable site around the user's code.

The content, the users and even the address of a WordPress live in its MySQL, not in the folder. Here
it runs on SQLite, freshly installed with made-up users and posts, and never with the real wp-config.php.
Works with a whole installation, a wp-content folder, a theme or a plugin.
"""
from __future__ import annotations

import io
import json
import os
import re
import secrets as rnd
import shlex
import shutil
import subprocess
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

import httpx

from .. import config
from . import privacy, process

CORE = "https://wordpress.org/latest.tar.gz"
SQLITE = "https://downloads.wordpress.org/plugin/sqlite-database-integration.zip"
SITE = ".aegis-wordpress"
PASSWORD = "aegis-demo-1"
USERS = {"admin": "administrator", "edu": "editor", "ana": "author", "luis": "subscriber", "sara": "subscriber"}
PHP = 'php -d sendmail_path=true -d display_errors=stderr -d memory_limit=512M'


@dataclass(frozen=True)
class Kind:
    name: str
    entry: str  # what to activate: the theme's folder or the plugin's file


def detect(folder: Path) -> Kind | None:
    """What part of a WordPress this folder is; None if it isn't."""
    if (folder / "wp-includes" / "version.php").is_file():
        return Kind("site", "")
    if (folder / "wp-content").is_dir():
        return Kind("content", "wp-content")
    if (folder / "themes").is_dir() and (folder / "plugins").is_dir():
        return Kind("content", ".")
    slug = re.sub(r"[^\w-]+", "-", folder.name.lower()).strip("-") or "project"
    if (folder / "style.css").is_file() and _header(folder / "style.css", "Theme Name"):
        return Kind("theme", slug)
    main = next((p for p in sorted(folder.glob("*.php")) if _header(p, "Plugin Name")), None)
    return Kind("plugin", f"{slug}/{main.name}") if main else None


def _header(p: Path, field: str) -> bool:
    with p.open("rb") as f:
        return re.search(rb"^[ \t/*#@]*" + field.encode() + rb":\s*\S", f.read(8192), re.MULTILINE) is not None


def _is_default_theme(style: Path) -> bool:
    return style.is_file() and b"Author: the WordPress team" in style.read_bytes()[:8192]


def own_files(root: str, dirs: list[str], files: list[str]) -> list[str]:
    """The files of this folder that belong to the project, not to WordPress or to the setup by AEGIS.
    Also takes out of `dirs` what comes with WordPress."""
    if "wp-includes" in dirs and "wp-content" in dirs:
        dirs[:] = ["wp-content"]
        return []
    if os.path.isdir(os.path.join(root, "mu-plugins", "sqlite-database-integration")):
        dirs[:] = [d for d in dirs if d != "database"]
        return [f for f in files if f not in ("db.php", "index.php")]
    if os.path.basename(root) in ("plugins", "themes"):
        dirs[:] = [d for d in dirs if d != "akismet" and not _is_default_theme(Path(root) / d / "style.css")]
        return [f for f in files if f not in ("hello.php", "index.php")]
    return files


def build(copy: Path, kind: Kind) -> tuple[str, str]:
    """Set up the site in the copy. Returns the start command and what the attacker should know."""
    if shutil.which("php") is None:
        raise RuntimeError("WordPress needs PHP and it isn't installed (on macOS: brew install php).")
    site = copy if kind.name == "site" else copy / SITE
    if kind.name != "site":
        shutil.copytree(_download("wordpress", CORE), site)
    content = site / "wp-content"
    if kind.name == "content":
        shutil.rmtree(content)
        process.link(content, copy / kind.entry)
    elif kind.name in ("theme", "plugin"):
        process.link(content / f"{kind.name}s" / kind.entry.split("/")[0], copy)

    # Drop-ins of the real server: they'd look for its cache or its database.
    for name in ("db.php", "object-cache.php", "advanced-cache.php"):
        (content / name).unlink(missing_ok=True)
    driver = content / "mu-plugins" / "sqlite-database-integration"
    shutil.copytree(_download("sqlite-database-integration", SQLITE), driver, dirs_exist_ok=True)
    (content / "db.php").write_text((driver / "db.copy").read_text(encoding="utf-8")
                                    .replace("{SQLITE_IMPLEMENTATION_FOLDER_PATH}", str(driver))
                                    .replace("{SQLITE_PLUGIN}", "sqlite-database-integration/load.php"), encoding="utf-8")
    _write_config(site)
    (site / "aegis-router.php").write_text(ROUTER, encoding="utf-8")
    setup = site / "aegis-setup.php"
    setup.write_text(SETUP, encoding="utf-8")
    try:
        _php(copy, setup, "install", json.dumps({"users": USERS, "password": PASSWORD}))
        names = json.loads(_php(copy, setup, "list", kind.name, kind.entry).rsplit("\n", 1)[-1])
        broken = []
        # One process each: a plugin that breaks doesn't take the rest with it.
        for what, name in [("theme", t) for t in names["themes"]] + [("plugin", p) for p in names["plugins"]]:
            try:
                _php(copy, setup, what, name)
            except RuntimeError:
                broken.append(name)
    finally:
        setup.unlink()
    if kind.entry and kind.name in ("theme", "plugin") and broken:
        raise RuntimeError(f"The {kind.name} breaks WordPress when activated.")
    brief = (f"It is a WordPress with sample content. Accounts (password {PASSWORD}): "
             + ", ".join(f"{u} ({role})" for u, role in USERS.items())
             + ". Log in at /wp-login.php (fields log and pwd). Focus on the project's own theme and plugins (REST routes, "
               "admin-ajax actions, shortcodes, forms), not on WordPress itself.")
    if broken:
        brief += f" Not active, because they fail here: {', '.join(broken)}."
    root = "." if kind.name == "site" else SITE
    return f'{PHP} -S "$HOST:$PORT" -t {root} {root}/aegis-router.php', brief


def _download(name: str, url: str) -> Path:
    """The official package, kept for next time."""
    folder = config.HOME / "cache" / name
    if folder.is_dir():
        return folder
    try:
        r = httpx.get(url, timeout=120.0, follow_redirects=True)
        r.raise_for_status()
    except httpx.HTTPError as e:
        raise RuntimeError(f"Couldn't download {url}: {e}") from e
    tmp = folder.with_name(f"{name}.{rnd.token_hex(4)}")
    tmp.mkdir(parents=True)
    try:
        if url.endswith(".zip"):
            zipfile.ZipFile(io.BytesIO(r.content)).extractall(tmp)
        else:
            tarfile.open(fileobj=io.BytesIO(r.content)).extractall(tmp, filter="data")
        (tmp / name).rename(folder)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return folder


def _write_config(site: Path) -> None:
    """A new wp-config.php; from the real one, only the table prefix, which isn't secret."""
    real = site / "wp-config.php"
    old = real.read_text(encoding="utf-8", errors="replace") if real.is_file() else ""
    m = re.search(r"\$table_prefix\s*=\s*['\"](\w+)['\"]", old)
    salts = "\n".join(f"define('{k}', '{rnd.token_hex(32)}');" for k in (
        "AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"))
    real.unlink(missing_ok=True)
    real.write_text(CONFIG_PHP.replace("%SALTS%", salts).replace("%PREFIX%", m[1] if m else "wp_"), encoding="utf-8")


def _php(copy: Path, script: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not privacy.is_secret(k, v)}
    cmd = [*PHP.split(), str(script), *args]
    run = privacy.locked(shlex.join(cmd), copy) if privacy.can_lock() else cmd
    try:
        p = subprocess.run(run, cwd=copy, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=90)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError("WordPress took too long to set up.") from e
    if p.returncode or "aegis-ok" not in p.stdout:
        raise RuntimeError(f"WordPress couldn't be set up:\n{(p.stdout + p.stderr)[-1500:]}")
    return p.stdout.replace("aegis-ok", "").strip()


CONFIG_PHP = """<?php
// Written by AEGIS for a disposable copy: SQLite, no real keys.
define('DB_NAME', 'aegis'); define('DB_USER', ''); define('DB_PASSWORD', ''); define('DB_HOST', '');
define('DB_CHARSET', 'utf8mb4'); define('DB_COLLATE', '');
%SALTS%
$table_prefix = '%PREFIX%';
$aegis_host = $_SERVER['HTTP_HOST'] ?? 'localhost';
define('WP_HOME', 'http://' . $aegis_host); define('WP_SITEURL', 'http://' . $aegis_host);
define('DISABLE_WP_CRON', true); define('AUTOMATIC_UPDATER_DISABLED', true); define('WP_HTTP_BLOCK_EXTERNAL', true);
define('WP_DEBUG', false);
if (!defined('ABSPATH')) define('ABSPATH', __DIR__ . '/');
require_once ABSPATH . 'wp-settings.php';
"""

ROUTER = """<?php
// Pretty addresses for PHP's own server, as Apache or nginx would do.
$root = $_SERVER['DOCUMENT_ROOT'];
$path = rawurldecode(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/');
if (preg_match('#(^|/)\\\\.(?!well-known)|/aegis-|\\\\.sqlite#', $path)) { http_response_code(404); return true; }
if (is_dir($root . $path) && is_file(rtrim($root . $path, '/') . '/index.php') && $path !== '/') {
    if (substr($path, -1) !== '/') { header('Location: ' . $path . '/', true, 301); return true; }
    return false;
}
if ($path !== '/' && is_file($root . $path)) return false;
$_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = '/index.php';
$_SERVER['SCRIPT_FILENAME'] = $root . '/index.php';
chdir($root);
require $root . '/index.php';
"""

SETUP = """<?php
[, $what, $arg, $entry] = $argv + [2 => '', 3 => ''];
$_SERVER += ['HTTP_HOST' => 'localhost', 'REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET', 'SERVER_PROTOCOL' => 'HTTP/1.1'];
if ($what === 'install') define('WP_INSTALLING', true);
require __DIR__ . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
require_once ABSPATH . 'wp-admin/includes/plugin.php';
if ($what === 'install') {
    $in = json_decode($arg, true);
    wp_install('Demo site', 'admin', 'admin@example.com', true, '', $in['password']);
    foreach ($in['users'] as $name => $role) {
        if ($name === 'admin') continue;
        $id = wp_insert_user(['user_login' => $name, 'user_pass' => $in['password'], 'user_email' => "$name@example.com", 'role' => $role]);
        if (is_wp_error($id)) { fwrite(STDERR, $id->get_error_message()); exit(1); }
    }
    foreach (['publish' => 'Public post', 'private' => 'Private notes of the admin', 'draft' => 'Unpublished draft'] as $status => $title)
        wp_insert_post(['post_title' => $title, 'post_content' => "Sample content: $title.", 'post_status' => $status, 'post_author' => 1]);
    update_option('permalink_structure', '/%postname%/');
    update_option('users_can_register', 1);
} elseif ($what === 'list') {
    $themes = $arg === 'theme' ? [$entry] : ($arg === 'plugin' ? [] : array_keys(wp_get_themes()));
    // The site's own theme is unknown (it was in the database): one that isn't WordPress's, a child theme if there is one.
    $own = array_filter($themes, fn($t) => stripos((string) wp_get_theme($t)->get('Author'), 'the WordPress team') === false);
    usort($own, fn($a, $b) => (int) (wp_get_theme($a)->get_template() === $a) - (int) (wp_get_theme($b)->get_template() === $b));
    $plugins = $arg === 'plugin' ? [$entry] : ($arg === 'theme' ? [] : array_keys(get_plugins()));
    echo json_encode(['themes' => array_slice($own, 0, 1), 'plugins' => array_values($plugins)]);
} elseif ($what === 'theme') {
    if (!wp_get_theme($arg)->exists() || wp_get_theme($arg)->errors()) exit(1);
    switch_theme($arg);
} else {
    $e = activate_plugin($arg);
    if (is_wp_error($e)) { fwrite(STDERR, $e->get_error_message()); exit(1); }
}
flush_rewrite_rules();
echo 'aegis-ok';
"""
