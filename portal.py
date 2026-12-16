#!/usr/bin/env python3
import hmac, io, json, mimetypes, os, pwd, re, secrets, shutil, subprocess, tempfile, threading, time, zipfile
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, request, redirect, session, render_template_string, jsonify, send_file, abort

CFG = json.load(open('/etc/portal/config.json'))
SITES = '/srv/sites'
DB = SITES + '/sites.json'
SCAN = '/var/lib/portal/scan.txt'
LOCK = '/run/portal-busy'
VERSION = '2.8'
SELF = '/opt/portal/portal.py'
BAK = SELF + '.bak'
HOTSPOT = 'hotspot'
USER = CFG.get('user', 'user')
try:
    HOME = pwd.getpwnam(USER).pw_dir
except KeyError:
    HOME = '/'
# ці шляхи не можна видаляти, переміщувати чи перейменовувати
PROT = {'/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/opt', '/proc', '/root', '/run', '/sbin',
        '/srv', '/sys', '/usr', '/var', '/opt/portal', '/etc/portal', '/var/lib/portal', SITES, HOME}

app = Flask(__name__)
app.secret_key = CFG['secret']
app.config['MAX_CONTENT_LENGTH'] = 1024 * 1024 * 1024
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_HTTPONLY'] = True
FAILS = {}
ROOTS = [r for r in (HOME, SITES, '/var/log') if r != '/']   # без «повного доступу» файловий менеджер бачить тільки це
PROT |= {'/etc/passwd', '/etc/shadow', '/etc/fstab', '/etc/ssh', '/etc/sudoers', '/usr/bin', '/usr/sbin', '/usr/lib', '/lib/modules'}


@app.errorhandler(ValueError)
def _bad(e):
    return jsonify(error=str(e)), 403


def sh(*a, t=60):
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=t)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:
        return 1, str(e)


# ---------- Wi-Fi ----------
def ap_active():
    return HOTSPOT in sh('nmcli', '-t', '-f', 'NAME', 'connection', 'show', '--active')[1].split('\n')


def my_ip():
    out = sh('nmcli', '-g', 'IP4.ADDRESS', 'device', 'show', 'wlan0')[1]
    return out.split('\n')[0].split('/')[0] if out else ''


def nets():
    if ap_active():  # у режимі точки доступу чип не сканує, беремо збережений скан
        try:
            raw = open(SCAN).read()
        except OSError:
            raw = ''
    else:
        raw = sh('nmcli', '-t', '-f', 'SSID,SIGNAL,SECURITY', 'device', 'wifi', 'list', '--rescan', 'yes')[1]
    seen = {}
    for l in raw.split('\n'):
        p = re.split(r'(?<!\\):', l)
        try:
            if len(p) >= 2 and p[0]:
                s = p[0].replace('\\:', ':')
                seen[s] = max(seen.get(s, 0), int(p[1] or 0))
        except ValueError:
            pass
    return sorted(seen.items(), key=lambda x: -x[1])


def do_connect(ssid, pw):
    open(LOCK, 'w').close()
    try:
        time.sleep(3)  # щоб браузер встиг отримати відповідь
        sh('nmcli', 'connection', 'down', HOTSPOT)
        sh('nmcli', 'connection', 'delete', 'w-' + ssid)
        cmd = ['nmcli', 'connection', 'add', 'type', 'wifi', 'ifname', 'wlan0',
               'con-name', 'w-' + ssid, 'ssid', ssid, '802-11-wireless.band', 'bg']
        if pw:
            cmd += ['wifi-sec.key-mgmt', 'wpa-psk', 'wifi-sec.psk', pw]
        sh(*cmd)
        rc, _ = sh('nmcli', '-w', '30', 'connection', 'up', 'w-' + ssid, t=45)
        if rc != 0:  # не вийшло: прибираємо профіль і повертаємо точку доступу
            sh('nmcli', 'connection', 'delete', 'w-' + ssid)
            sh('nmcli', 'connection', 'up', HOTSPOT)
    finally:
        if os.path.exists(LOCK):
            os.remove(LOCK)


# ---------- Сайти ----------
def load():
    try:
        return json.load(open(DB))
    except Exception:
        return {}


def save(d):
    json.dump(d, open(DB, 'w'))


def remove(name):
    d = load()
    sh('systemctl', 'disable', '--now', 'site-%s' % name)
    for f in ('/etc/systemd/system/site-%s.service' % name, '/etc/nginx/conf.d/site-%s.conf' % name, '/etc/nginx/conf.d/site-%s.conf.off' % name):
        if os.path.exists(f):
            os.remove(f)
    shutil.rmtree('%s/%s' % (SITES, name), ignore_errors=True)
    sh('systemctl', 'daemon-reload')
    sh('systemctl', 'reload', 'nginx')
    d.pop(name, None)
    save(d)


LEDS = '/sys/class/leds'


LEDCFG = '/etc/portal/leds.json'


LEDCOMBO = {'off': [], 'red': ['red'], 'green': ['green'], 'blue': ['blue'], 'yellow': ['red', 'green'],
            'cyan': ['green', 'blue'], 'purple': ['red', 'blue'], 'white': ['red', 'green', 'blue']}


def site_log(name, n=25):
    return sh('journalctl', '-u', 'site-%s' % name, '-n', str(n), '--no-pager', '-o', 'cat')[1]


def hint(log):
    m = re.search(r"No module named '([\w.]+)'", log)
    if m:
        return ("Не вистачає модуля «%s». Якщо це бібліотека, встанови її в розділі «Бібліотеки» "
                "(або додай у requirements.txt). Якщо це твій файл, перевір його назву." % m.group(1))
    if re.search(r'Failed to find attribute|Failed to parse|has no attribute', log):
        return ("gunicorn не знайшов Flask-змінну. Для запису app:app у app.py має бути рядок "
                "app = Flask(__name__). Інший модуль:змінну можна вказати, завантаживши архів ще раз.")
    if 'Address already in use' in log:
        return 'Порт зайнятий іншою програмою. Видали сайт і створи знову.'
    if 'Permission denied' in log:
        return 'Немає прав на файли. Виконай: sudo chown -R user /srv/sites/НАЗВА'
    if re.search(r'SyntaxError|IndentationError', log):
        return 'Помилка в коді Python: файл і рядок вказані в логу нижче.'
    if 'Worker failed to boot' in log or 'Traceback' in log:
        return 'Застосунок упав під час запуску: причина в останніх рядках логу нижче.'
    return ''


def report(name, wait=5):
    time.sleep(wait)
    st = sh('systemctl', 'is-active', 'site-' + name)[1]
    nr = sh('systemctl', 'show', '-p', 'NRestarts', '--value', 'site-' + name)[1]
    if st == 'active' and nr in ('', '0'):
        return ''
    lg = site_log(name)
    return '❌ Сайт не працює (стан: %s, перезапусків: %s).\n%s\nЛог:\n%s' % (st, nr or '0', hint(lg), lg[-800:])


def deploy(name, f, entry):
    remove(name)
    d = load()
    path = '%s/%s' % (SITES, name)
    os.makedirs(path)
    tmp = SITES + '/.up.zip'
    f.save(tmp)
    with zipfile.ZipFile(tmp) as z:
        for m in z.namelist():
            if m.startswith('/') or '..' in m.split('/'):
                raise ValueError('Небезпечний архів')
        z.extractall(path)
    os.remove(tmp)
    items = [i for i in os.listdir(path) if i != '__MACOSX']
    if len(items) == 1 and os.path.isdir('%s/%s' % (path, items[0])):
        inner = '%s/%s' % (path, items[0])
        for i in os.listdir(inner):
            shutil.move('%s/%s' % (inner, i), path)
        os.rmdir(inner)
    used = {v['port'] for v in d.values()}
    port = 8001
    while port in used:
        port += 1
    if os.path.exists(path + '/app.py') or entry:
        kind = 'flask'
        sh('python3', '-m', 'venv', path + '/venv', t=120)
        pkgs = ['gunicorn']
        if os.path.exists(path + '/requirements.txt'):
            pkgs = ['-r', path + '/requirements.txt', 'gunicorn']
        prc, pout = sh(path + '/venv/bin/pip', 'install', *pkgs, t=900)
        sh('chown', '-R', USER, path)
        open('/etc/systemd/system/site-%s.service' % name, 'w').write(
            '[Unit]\nDescription=site %s\nAfter=network.target\n[Service]\nUser=%s\n'
            'WorkingDirectory=%s\nExecStart=%s/venv/bin/gunicorn -w 1 -b 0.0.0.0:%d %s\n'
            'Restart=always\n[Install]\nWantedBy=multi-user.target\n'
            % (name, USER, path, path, port, entry or 'app:app'))
        sh('systemctl', 'daemon-reload')
        sh('systemctl', 'enable', '--now', 'site-%s' % name)
    else:
        kind = 'static'
        open('/etc/nginx/conf.d/site-%s.conf' % name, 'w').write(
            'server { listen %d; root %s; index index.html;\n'
            ' location / { try_files $uri $uri/ =404; } }\n' % (port, path))
        sh('systemctl', 'reload', 'nginx')
    d[name] = {'type': kind, 'port': port, 'entry': (entry or 'app:app') if kind == 'flask' else ''}
    save(d)
    if kind == 'flask':
        msg = report(name)
        if prc != 0:
            msg = '❌ Не вдалося встановити бібліотеки:\n' + pout[-600:] + ('\n\n' + msg if msg else '')
        return msg
    return '' if os.path.exists(path + '/index.html') else 'Увага: в архіві немає index.html і app.py, сайт буде порожній (404).'


def check_pw(pw):
    if 'hash' in CFG:
        return check_password_hash(CFG['hash'], pw)
    return hmac.compare_digest(pw.encode(), CFG.get('password', '').encode())


def set_creds(login, pw, must=False):
    CFG['login'] = login
    CFG['hash'] = generate_password_hash(pw, method='pbkdf2:sha256')
    CFG.pop('password', None)
    CFG.pop('must_change', None)
    if must:
        CFG['must_change'] = True
    json.dump(CFG, open('/etc/portal/config.json', 'w'))
    open('/etc/portal/ttyd.env', 'w').write('TTYD_CRED="%s:%s"\n' % (login, pw))
    for f in ('/etc/portal/config.json', '/etc/portal/ttyd.env'):
        os.chmod(f, 0o600)
    sh('systemctl', 'restart', 'ttyd')


def led_list():
    out = []
    names = sorted(os.listdir(LEDS)) if os.path.isdir(LEDS) else []
    for n in names:
        def rd(f):
            try:
                return open('%s/%s/%s' % (LEDS, n, f)).read().strip()
            except OSError:
                return ''
        trig = rd('trigger')
        cur = re.search(r'\[(.*?)\]', trig)
        out.append({'name': n, 'b': rd('brightness'), 'max': rd('max_brightness') or '1',
                    'trig': cur.group(1) if cur else '', 'trigs': [t.strip('[]') for t in trig.split()]})
    return out


def led_set(n, mode, on=500, off=500, level=1):
    d = '%s/%s' % (LEDS, n)

    errs = []

    def w(f, v):
        try:
            open('%s/%s' % (d, f), 'w').write(str(v))
        except OSError as e:
            errs.append('%s/%s: %s' % (n, f, e.strerror))
    try:
        mx = open(d + '/max_brightness').read().strip()
    except OSError:
        mx = '1'
    if mode == 'off':
        w('trigger', 'none'); w('brightness', 0)
    elif mode == 'on':
        w('trigger', 'none'); w('brightness', mx)
    elif mode == 'level':
        w('trigger', 'none'); w('brightness', max(0, min(level, int(mx))))
    elif mode == 'blink':
        if '[timer]' not in rd(d + '/trigger'):
            w('trigger', 'timer')
        w('delay_on', on); w('delay_off', off)
    else:
        w('trigger', mode)
    return errs


def led_save(n, args):
    try:
        d = json.load(open(LEDCFG))
    except Exception:
        d = {}
    d[n] = args
    json.dump(d, open(LEDCFG, 'w'))


def apply_saved_leds():
    try:
        d = json.load(open(LEDCFG))
    except Exception:
        return
    for n, a in d.items():
        if os.path.isdir('%s/%s' % (LEDS, n)):
            led_set(n, *a)


def cf_install(text):
    m = re.search(r'eyJ[A-Za-z0-9_=-]{20,}', text)
    if not m:
        return 'Токен не знайдено. Встав команду з Cloudflare або сам токен.'
    if not shutil.which('cloudflared'):
        sh('curl', '-fsSL', '-o', '/tmp/cf.deb',
           'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64.deb', t=300)
        sh('dpkg', '-i', '/tmp/cf.deb')
    sh('cloudflared', 'service', 'uninstall')
    rc, out = sh('cloudflared', 'service', 'install', m.group(0), t=120)
    return 'Cloudflare Tunnel встановлено.' if rc == 0 else 'Помилка: ' + out[-300:]


# ---------- Файловий менеджер ----------
def P(p):
    p = '/' + os.path.normpath(p or '/').lstrip('/')
    if not session.get('full') and not any(p == r or p.startswith(r.rstrip('/') + '/') for r in ROOTS):
        raise ValueError('Ця тека закрита. Відкрий «Файлову систему» в бічній панелі (повний доступ).')
    return p


def chk(p):
    if p in PROT:
        raise ValueError('Захищений шлях: ' + p)


def cn(n):
    n = (n or '').strip()
    if not n or n in ('.', '..') or '/' in n or '\0' in n:
        raise ValueError('Некоректна назва')
    return n


def uniq(d, name, isdir=False):
    if not os.path.lexists(os.path.join(d, name)):
        return name
    b, e = (name, '') if isdir else os.path.splitext(name)
    i = 1
    while True:
        c = '%s (копія%s)%s' % (b, '' if i == 1 else ' %d' % i, e)
        if not os.path.lexists(os.path.join(d, c)):
            return c
        i += 1


def own(p):
    if p.startswith(HOME.rstrip('/') + '/') or p.startswith(SITES + '/'):
        sh('chown', '-R', USER, p)


def zadd(z, path):
    top = os.path.dirname(path)
    if os.path.isdir(path) and not os.path.islink(path):
        for r, ds, fs in os.walk(path):
            if not ds and not fs:
                z.write(r, os.path.relpath(r, top))
            for f in fs:
                fp = os.path.join(r, f)
                z.write(fp, os.path.relpath(fp, top))
    else:
        z.write(path, os.path.basename(path))


def do_op(op, j):
    if op in ('mkdir', 'touch'):
        p = os.path.join(P(j.get('dir')), cn(j.get('name')))
        if op == 'mkdir':
            os.mkdir(p)
        else:
            open(p, 'x').close()
        own(p)
        return 'Створено'
    if op == 'rename':
        s = P(j.get('src'))
        chk(s)
        d = os.path.join(os.path.dirname(s), cn(j.get('name')))
        if os.path.lexists(d):
            raise ValueError('Така назва вже є')
        os.rename(s, d)
        return 'Перейменовано'
    if op == 'delete':
        for s in map(P, j.get('items', [])):
            chk(s)
            if os.path.isdir(s) and not os.path.islink(s):
                shutil.rmtree(s)
            elif os.path.lexists(s):
                os.remove(s)
        return 'Видалено'
    if op in ('copy', 'move'):
        dest = P(j.get('dest'))
        if not os.path.isdir(dest):
            raise ValueError('Теки призначення немає')
        n = 0
        for s in map(P, j.get('items', [])):
            if op == 'move':
                chk(s)
            if not os.path.lexists(s):
                continue
            isd = os.path.isdir(s) and not os.path.islink(s)
            if isd and (dest == s or dest.startswith(s + '/')):
                raise ValueError('Не можна вставити теку саму в себе')
            if op == 'move' and os.path.dirname(s) == dest:
                continue
            t = os.path.join(dest, uniq(dest, os.path.basename(s), isd))
            if op == 'copy':
                if isd:
                    shutil.copytree(s, t, symlinks=True)
                else:
                    shutil.copy2(s, t, follow_symlinks=False)
            else:
                shutil.move(s, t)
            own(t)
            n += 1
        return ('Скопійовано: %d' if op == 'copy' else 'Переміщено: %d') % n
    if op == 'zip':
        its = [P(x) for x in j.get('items', [])]
        d = P(j.get('dir'))
        name = uniq(d, (os.path.basename(its[0]) if len(its) == 1 else 'Архів') + '.zip')
        out = os.path.join(d, name)
        with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
            for s in its:
                zadd(z, s)
        own(out)
        return 'Створено ' + name
    if op == 'unzip':
        s = P(j.get('src'))
        d = os.path.dirname(s)
        stem = os.path.splitext(os.path.basename(s))[0] or 'архів'
        t = os.path.join(d, uniq(d, stem, True))
        with zipfile.ZipFile(s) as z:
            for m in z.namelist():
                if m.startswith('/') or '..' in m.split('/'):
                    raise ValueError('Небезпечний архів')
            os.makedirs(t)
            z.extractall(t)
        own(t)
        return 'Розпаковано в ' + os.path.basename(t)
    raise ValueError('Невідома дія')


@app.route('/api/ls')
def api_ls():
    p = P(request.args.get('p'))
    if not os.path.isdir(p):
        return jsonify(error='Немає такої теки'), 404
    out = []
    try:
        with os.scandir(p) as it:
            for e in it:
                try:
                    st = e.stat()
                    out.append(dict(n=e.name, d=e.is_dir(), s=st.st_size, m=int(st.st_mtime)))
                except OSError:
                    out.append(dict(n=e.name, d=False, s=0, m=0))
    except PermissionError:
        return jsonify(error='Немає доступу'), 403
    return jsonify(p=p, items=out)


@app.route('/api/op', methods=['POST'])
def api_op():
    j = request.get_json(silent=True) or {}
    try:
        return jsonify(ok=True, msg=do_op(j.get('op'), j))
    except Exception as e:
        return jsonify(error=str(e)), 400


@app.route('/api/read')
def api_read():
    p = P(request.args.get('p'))
    if not os.path.isfile(p):
        return jsonify(error='Немає такого файлу'), 404
    if os.path.getsize(p) > 2 * 1024 * 1024:
        return jsonify(error='Файл завеликий для редактора (понад 2 МБ)', bin=True), 400
    data = open(p, 'rb').read()
    if b'\0' in data[:8000]:
        return jsonify(error='Це не текстовий файл', bin=True), 400
    return jsonify(text=data.decode('utf-8', 'replace'))


@app.route('/api/write', methods=['POST'])
def api_write():
    j = request.get_json(silent=True) or {}
    p = P(j.get('p'))
    if os.path.isdir(p):
        return jsonify(error='Це тека'), 400
    new = not os.path.exists(p)
    try:
        with open(p, 'w', encoding='utf-8', newline='') as f:
            f.write(j.get('text', ''))
    except OSError as e:
        return jsonify(error=str(e)), 400
    if new:
        own(p)
    return jsonify(ok=True)


@app.route('/api/dl')
def api_dl():
    p = P(request.args.get('p'))
    inline = request.args.get('i') == '1'
    if os.path.isdir(p):
        tf = tempfile.TemporaryFile()
        with zipfile.ZipFile(tf, 'w', zipfile.ZIP_DEFLATED) as z:
            zadd(z, p)
        tf.seek(0)
        return send_file(tf, mimetype='application/zip', as_attachment=True,
                         download_name=(os.path.basename(p) or 'root') + '.zip')
    if not os.path.isfile(p):
        abort(404)
    mt = mimetypes.guess_type(p)[0] or 'application/octet-stream'
    ok = inline and mt.split('/')[0] in ('image', 'audio', 'video')
    r = send_file(p, mimetype=mt, as_attachment=not ok, download_name=os.path.basename(p))
    if ok:  # навіть якщо відкрити напряму, SVG не зможе виконати скрипт
        r.headers['Content-Security-Policy'] = 'sandbox'
    return r


@app.route('/api/upload', methods=['POST'])
def api_upload():
    d = P(request.form.get('dir'))
    if not os.path.isdir(d):
        return jsonify(error='Теки призначення немає'), 400
    n = 0
    try:
        for f in request.files.getlist('f'):
            dst = os.path.join(d, uniq(d, cn(os.path.basename(f.filename or ''))))
            f.save(dst)
            own(dst)
            n += 1
    except Exception as e:
        return jsonify(error=str(e)), 400
    return jsonify(ok=True, msg='Завантажено файлів: %d' % n)


@app.route('/api/wifi')
def api_wifi():
    return jsonify(ap=ap_active(), ip=my_ip(), nets=nets())


# ---------- Веб ----------
CSS = r'''
:root{--win:#fafafb;--head:#ebebeb;--side:#ebebeb;--view:#fff;--ink:#2e3436;--dim:#77767b;--line:#d5d5d8;--acc:#3584e4;--accbg:#3584e4;--hov:#00000012;--btn:#00000010;--selbg:#3584e440;--red:#c01c28;--shadow:0 10px 40px #0007;box-sizing:border-box}
@media (prefers-color-scheme:dark){:root{--win:#242424;--head:#303030;--side:#2b2b2b;--view:#1e1e1e;--ink:#fff;--dim:#9a9996;--line:#3d3d3d;--acc:#78aeed;--hov:#ffffff14;--btn:#ffffff14;--selbg:#78aeed40;--red:#ff7b63}}
*{box-sizing:border-box}[hidden]{display:none!important}
html,body{height:100%;margin:0}
body{font-family:Cantarell,"Adwaita Sans","Noto Sans","Segoe UI",system-ui,sans-serif;font-size:15px;color:var(--ink);overflow:hidden;padding-bottom:env(safe-area-inset-bottom,0px);
background:radial-gradient(1.5px 1.5px at 12% 22%,#fffc,transparent),radial-gradient(1px 1px at 74% 14%,#fffb,transparent),radial-gradient(1.5px 1.5px at 88% 70%,#fffa,transparent),radial-gradient(1px 1px at 30% 82%,#fffb,transparent),linear-gradient(135deg,#1a1a3a 0%,#3a2d6b 45%,#c0447a 130%);display:flex;flex-direction:column}
.top{height:30px;flex:none;background:#000;color:#fff;display:flex;align-items:center;justify-content:space-between;padding:env(safe-area-inset-top,0px) 14px 0;box-sizing:content-box;font-size:.88rem;font-weight:600}
.top a{color:#fff;text-decoration:none;padding:3px 12px;border-radius:99px}.top a:hover{background:#ffffff22}
.desk{flex:1;min-height:0;display:flex;align-items:center;justify-content:center;padding:14px}
.win{width:min(1100px,100%);height:min(780px,100%);background:var(--win);border-radius:12px;box-shadow:var(--shadow);display:flex;flex-direction:column;overflow:hidden;border:1px solid #0004}
.hb{height:48px;flex:none;background:var(--head);display:flex;align-items:center;gap:6px;padding:0 8px;border-bottom:1px solid var(--line)}
.grp{display:flex;gap:1px;background:var(--btn);border-radius:7px}
.ib{border:0;background:var(--btn);color:var(--ink);min-width:34px;height:34px;border-radius:7px;cursor:pointer;display:grid;place-items:center;font:inherit;flex:none}
.grp .ib{background:none}.ib:hover:not(:disabled){background:var(--hov)}.ib:disabled{opacity:.35;cursor:default}
.ib svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
:focus-visible{outline:2px solid var(--acc);outline-offset:-2px}
.path{flex:1;min-width:0;display:flex;align-items:center;background:var(--btn);border-radius:7px;height:34px;padding:2px;overflow-x:auto;scrollbar-width:none}
.crumb{border:0;background:none;color:var(--ink);font:inherit;font-size:.9rem;padding:0 10px;height:30px;border-radius:5px;cursor:pointer;white-space:nowrap;flex:none}
.crumb:hover{background:var(--hov)}.crumb.last{font-weight:700;background:var(--hov)}.sep{color:var(--dim);flex:none}
.tb{flex:none;display:flex;gap:4px;padding:6px 8px;overflow-x:auto;scrollbar-width:none;border-bottom:1px solid var(--line);background:var(--win)}
.tb button{flex:none;border:0;background:var(--btn);color:var(--ink);font:inherit;font-size:.85rem;padding:6px 11px;border-radius:7px;cursor:pointer}
.tb button:hover:not(:disabled){background:var(--hov)}.tb button:disabled{opacity:.35;cursor:default}.tb .dg:not(:disabled){color:var(--red)}
.tb i{flex:none;width:1px;background:var(--line);margin:3px 3px}
.nf .tb,.nf .fonly{display:none}
.cols{flex:1;min-height:0;display:flex}
.side{width:200px;flex:none;background:var(--side);border-right:1px solid var(--line);padding:8px 6px;overflow:auto}
.side h3{font-size:.75rem;color:var(--dim);margin:8px 10px 4px;font-weight:700}
.pl{display:flex;align-items:center;gap:10px;width:100%;border:0;background:none;color:var(--ink);font:inherit;font-size:.9rem;padding:7px 10px;border-radius:7px;cursor:pointer;text-align:left;text-decoration:none}
.pl:hover{background:var(--hov)}.pl.on{background:var(--selbg)}.pl.over{outline:2px dashed var(--acc)}
.view{flex:1;min-width:0;background:var(--view);overflow:auto;padding:10px}
.view.drop{outline:2px dashed var(--acc);outline-offset:-6px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(104px,1fr));gap:4px;align-content:start}
.it{border-radius:9px;color:var(--ink);font-size:.85rem;cursor:default;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;overflow-wrap:anywhere}
.it:hover{background:var(--hov)}.it.sel{background:var(--selbg)}.it.cut{opacity:.5}.it.over{outline:2px dashed var(--acc)}
.ic{display:block;flex:none}.ic svg,.ic img{display:block;width:100%;height:100%;object-fit:cover;border-radius:4px}
.grid .it{display:flex;flex-direction:column;align-items:center;gap:6px;padding:10px 6px 8px;text-align:center}
.grid .ic{width:64px;height:64px}.grid .m,.grid .d{display:none}
.lst .it{display:flex;align-items:center;gap:10px;padding:5px 8px}
.lst .ic{width:24px;height:24px}.lst .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lst .m{width:70px;text-align:right;color:var(--dim);font-size:.8rem}.lst .d{width:140px;color:var(--dim);font-size:.8rem}
.empty{color:var(--dim);text-align:center;padding:60px 20px}
.stat{flex:none;padding:5px 14px;font-size:.8rem;color:var(--dim);background:var(--win);border-top:1px solid var(--line);display:flex;justify-content:space-between;gap:8px}
.cm{position:fixed;display:none;background:var(--view);border:1px solid var(--line);border-radius:9px;box-shadow:var(--shadow);padding:4px;z-index:9;min-width:190px}
.cm button{display:block;width:100%;text-align:left;border:0;background:none;color:var(--ink);font:inherit;font-size:.9rem;padding:8px 12px;border-radius:6px;cursor:pointer}
.cm button:hover:not(:disabled){background:var(--hov)}.cm button:disabled{opacity:.4}.cm .dg{color:var(--red)}
.cm hr{border:0;border-top:1px solid var(--line);margin:4px 0}
.pane h2{margin:4px 0 12px;font-size:1.15rem}
.card{background:var(--win);border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin:0 0 10px}
.card p{margin:4px 0 8px}.card small{color:var(--dim);display:block;margin-top:6px}
.card input,.card select{width:100%;font:inherit;font-size:.9rem;padding:6px 9px;margin:3px 0;border:1px solid var(--line);border-radius:7px;background:var(--view);color:var(--ink);max-width:460px}
.b{font:inherit;font-size:.85rem;padding:5px 11px;border:0;border-radius:7px;background:var(--accbg);color:#fff;cursor:pointer;text-decoration:none;display:inline-block;margin:3px 3px 3px 0}
.b.r{background:var(--red);color:#fff}.b.g{background:var(--btn);color:var(--ink)}
.site{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:6px 0}.site b{flex:1;min-width:100px}.site form{margin:0}
.ov{position:fixed;inset:0;background:#0006;display:none;align-items:center;justify-content:center;padding:16px;z-index:5}
.ov.show{display:flex}
.ed{width:min(820px,100%);background:var(--view);border-radius:12px;overflow:hidden;box-shadow:var(--shadow);border:1px solid #0004}
.ed .hb{justify-content:space-between}
.ttl{flex:1;text-align:center;line-height:1.15;min-width:0}
.ttl b{display:block;font-size:.92rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ttl small{color:var(--dim);font-size:.72rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:block}
.sv{border:0;background:var(--accbg);color:#fff;font:inherit;padding:6px 14px;border-radius:7px;cursor:pointer}.sv:disabled{background:var(--btn);color:var(--dim);cursor:default}
.ed textarea{display:block;width:100%;height:min(62vh,540px);border:0;resize:none;padding:14px;font:.92rem/1.55 "Source Code Pro","DejaVu Sans Mono",Consolas,monospace;background:var(--view);color:var(--ink);outline:0;tab-size:4}
.pvb{padding:10px;display:flex;justify-content:center;max-height:75vh;overflow:auto}.pvb img,.pvb video{max-width:100%;max-height:70vh}.pvb audio{width:100%}
.toast{position:fixed;left:50%;bottom:calc(24px + env(safe-area-inset-bottom,0px));transform:translateX(-50%);background:#323232;color:#fff;padding:10px 18px;border-radius:99px;font-size:.9rem;display:none;z-index:10;max-width:92vw;box-shadow:0 4px 16px #0006}
.login{width:min(360px,100%);height:auto;padding:18px}.login h2{margin:0 0 10px}.login input{width:100%;font:inherit;padding:10px;margin:0 0 10px;border:1px solid var(--line);border-radius:7px;background:var(--view);color:var(--ink)}
.login .b{width:100%;margin:0}.err{color:var(--red);margin:0 0 8px}
@media(max-width:620px){.desk{padding:0}.win{border-radius:0;border:0}.cols{flex-direction:column}
.side{width:auto;display:flex;overflow-x:auto;border-right:0;border-bottom:1px solid var(--line);padding:4px;scrollbar-width:none}
.side h3{display:none}.pl{width:auto;flex:none;white-space:nowrap}.lst .d{display:none}.top{font-size:.8rem}}
'''

CSS += r'''
#rp{margin:0;padding:16px;white-space:pre-wrap;max-height:65vh;overflow:auto;font-size:.88rem;font-family:ui-monospace,"DejaVu Sans Mono",monospace}#rp.bad{color:var(--red)}
.sb{margin:8px 0}.sbh{display:flex;justify-content:space-between;gap:8px;font-size:.85rem;margin-bottom:3px}
.sbt{height:9px;background:var(--btn);border-radius:99px;overflow:hidden}.sbt i{display:block;height:100%;background:var(--accbg);border-radius:99px;transition:width .4s}
.sbt i.mid{background:#e5a50a}.sbt i.hi{background:var(--red)}
.sgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:8px}.st{background:var(--btn);border-radius:8px;padding:8px 10px}.st small{display:block;margin:0 0 2px}.st b{font-size:1.02rem}
.card h3{margin:0 0 6px;font-size:.95rem}
.tbl{width:100%;border-collapse:collapse;font-size:.85rem}.tbl td,.tbl th{padding:4px 6px;text-align:left;border-bottom:1px solid var(--line)}.tbl td:nth-child(n+3),.tbl th:nth-child(n+3){text-align:right}
.svc{display:inline-block;margin:2px 4px 2px 0;padding:2px 10px;border-radius:99px;font-size:.8rem;background:var(--btn)}.svc.ok{background:#26a26933;color:#1b7a4b}.svc.bad{background:#c01c2833;color:var(--red)}
.card .ms2{display:block;margin:6px 0;font-size:.85rem}.card .ms2 input{display:block}
.rlog{margin:8px 0 0;padding:10px;background:var(--btn);border-radius:8px;max-height:260px;overflow:auto;white-space:pre-wrap;font-size:.8rem}
.row2{display:flex;align-items:center;gap:12px;padding:9px 0;border-bottom:1px solid var(--line)}.row2:last-of-type{border:0}.row2>div{flex:1}.row2 small{display:block;margin:2px 0 0}
.pane{padding:12px 18px}.pane h2{margin:2px 0 10px}
.srow{border-bottom:1px solid var(--line);padding:7px 0}.srow:last-child{border:0}
.dot{width:10px;height:10px;border-radius:50%;background:#c01c28;flex:none}.dot.active{background:#26a269}.dot.off{background:#9a9996}
.site{display:flex;align-items:center;gap:5px;flex-wrap:wrap;margin:0}.site b{flex:1;min-width:90px}
.tag{font-size:.75rem;color:var(--dim);background:var(--btn);padding:2px 9px;border-radius:99px}
.pipd{margin:6px 0 2px;padding:8px 10px;background:var(--btn);border-radius:8px}
.pipd form{display:flex;flex-wrap:wrap;gap:4px;align-items:center}.pipd input{flex:1 1 100%;max-width:none}
.ledf{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:8px 0 0;padding-top:8px;border-top:1px solid var(--line)}
.presetf{display:flex;gap:6px;flex-wrap:wrap;align-items:center}.presetf select{width:auto;flex:1 1 150px}
.card .ms{display:flex;align-items:center;gap:6px;margin:0;font-size:.8rem;color:var(--dim);white-space:nowrap}.card .ms input{margin:0;width:76px}.card .ms input[type=time]{width:118px}.card .ms input[type=checkbox]{width:auto}
.ledf b{flex:1 1 100%}.ledf select,.ledf input{width:auto;flex:1 1 120px}
.card label{display:block;margin:6px 0;font-size:.88rem}.card label input{width:auto;margin-right:6px}
'''

JS = r'''
const $=id=>document.getElementById(id);
const ls={g(k){try{return localStorage.getItem(k)}catch(e){return null}},s(k,v){try{localStorage.setItem(k,v)}catch(e){}}};
const coarse=matchMedia('(pointer:coarse)').matches;
const TITLES={files:'',stat:'Стан системи',lte:'4G і трафік',wear:'Запис на флешку',bak:'Резервні копії',wifi:'Wi-Fi',sites:'Хостинг сайтів',cf:'Cloudflare Tunnel','sys-acc':'Акаунт','sys-led':'Світлодіоди','sys-upd':'Оновлення панелі','sys-sys':'Система'};
let cwd=CFG.home,items=[],vis=[],sel=new Set(),anchor=null,hist=[],fwd=[],clip=null,showHid=false,view='files',drag=null,edP='',edDirty=false,lpT=0,lp=false;
let mode=ls.g('mode')||(innerWidth<620?'lst':'grid');
const J=(d,n)=>d==='/'?'/'+n:d+'/'+n;
const par=p=>p.replace(/\/[^\/]*$/,'')||'/';
const ext=n=>n.includes('.')?n.split('.').pop().toLowerCase():'';
const IMG=/^(jpe?g|png|gif|webp|bmp|svg|avif)$/,AV=/^(mp3|ogg|wav|m4a|flac|mp4|webm|mov)$/,ARCX=/^(zip|tar|gz|7z|rar|bz2|xz|deb)$/;
const FOLDER='<svg viewBox="0 0 64 64"><path d="M6 14a4 4 0 0 1 4-4h14l6 6h24a4 4 0 0 1 4 4v6H6z" fill="#5e9bea"/><rect x="6" y="22" width="52" height="32" rx="4" fill="#99c1f1"/><rect x="6" y="22" width="52" height="5" fill="#b9d3f6"/></svg>';
const FILE='<svg viewBox="0 0 64 64"><path d="M14 6h26l12 12v36a4 4 0 0 1-4 4H14a4 4 0 0 1-4-4V10a4 4 0 0 1 4-4z" fill="#f6f5f4" stroke="#c0bfbc" stroke-width="2"/><path d="M40 6v12h12" fill="#deddda" stroke="#c0bfbc" stroke-width="2"/><path d="M18 28h28M18 35h28M18 42h20" stroke="#9a9996" stroke-width="2.5" stroke-linecap="round"/></svg>';
const ARC='<svg viewBox="0 0 64 64"><path d="M14 6h26l12 12v36a4 4 0 0 1-4 4H14a4 4 0 0 1-4-4V10a4 4 0 0 1 4-4z" fill="#f9f0c8" stroke="#c0bfbc" stroke-width="2"/><path d="M40 6v12h12" fill="#deddda" stroke="#c0bfbc" stroke-width="2"/><path d="M28 10h6M28 16h6M28 22h6M28 28h6" stroke="#e5a50a" stroke-width="3"/><rect x="26" y="34" width="10" height="12" rx="2" fill="#e5a50a"/></svg>';

function toast(m){const t=$('toast');t.textContent=m;t.style.display='block';clearTimeout(t._t);t._t=setTimeout(()=>t.style.display='none',3500)}
function size(b){if(b<1024)return b+' Б';const u=['КБ','МБ','ГБ'];let i=-1;do{b/=1024;i++}while(b>=1024&&i<2);return b.toFixed(b<10?1:0)+' '+u[i]}
const fdate=t=>t?new Date(t*1000).toLocaleString('uk-UA',{day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'}):'';
async function api(op,d){let r;try{r=await fetch('/api/op',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF':CFG.csrf},body:JSON.stringify(Object.assign({op},d))})}catch(e){toast('Немає зв’язку');return null}
 if(r.status===401){location.reload();return null}
 let j={};try{j=await r.json()}catch(e){}
 if(!r.ok){toast(j.error||'Помилка');return null}return j}

/* ---- навігація ---- */
async function ld(p,push){let r;try{r=await fetch('/api/ls?p='+encodeURIComponent(p))}catch(e){toast('Немає зв’язку');return false}
 if(r.status===401){location.reload();return false}
 const j=await r.json();if(!r.ok){toast(j.error||'Помилка');return false}
 if(push&&j.p!==cwd){hist.push(cwd);fwd=[]}
 cwd=j.p;items=j.items;sel=new Set();anchor=null;render();return true}
function go(p){if(view!=='files')location.hash='#files';return ld(p,true)}
function sorted(){return items.filter(i=>showHid||i.n[0]!=='.').sort((a,b)=>(b.d-a.d)||a.n.localeCompare(b.n,'uk',{numeric:true}))}
function crumbs(){const b=$('path');b.innerHTML='';
 const mk=(t,p,last)=>{const c=document.createElement('button');c.className='crumb'+(last?' last':'');c.textContent=t;c.onclick=()=>go(p);
  c.ondragover=e=>{if(drag)e.preventDefault()};c.ondrop=e=>{if(drag){e.preventDefault();moveTo(drag,p,e.ctrlKey)}};b.appendChild(c)};
 const sep=()=>{const s=document.createElement('span');s.className='sep';s.textContent='›';b.appendChild(s)};
 if(view!=='files'){mk(TITLES[view],cwd,true);return}
 const ps=cwd.split('/').filter(Boolean);mk('/',  '/',!ps.length);
 ps.forEach((s,i)=>{sep();mk(s,'/'+ps.slice(0,i+1).join('/'),i===ps.length-1)});b.scrollLeft=b.scrollWidth}
function mark(){let best='';
 document.querySelectorAll('.pl[data-p]').forEach(b=>{const p=b.dataset.p;if(view==='files'&&(cwd===p||cwd.startsWith(p==='/'?'/':p+'/'))&&p.length>=best.length)best=p});
 document.querySelectorAll('.pl').forEach(b=>b.classList.toggle('on',b.dataset.p!==undefined?(view==='files'&&b.dataset.p===best):b.dataset.v===view))}
function icon(i){const x=ext(i.n);if(i.d)return FOLDER;
 if(mode==='grid'&&IMG.test(x)&&x!=='svg'&&i.s<3e6)return '<img loading="lazy" alt="" src="/api/dl?i=1&p='+encodeURIComponent(J(cwd,i.n))+'">';
 return ARCX.test(x)?ARC:FILE}
function render(){crumbs();mark();const L=$('list');L.className=mode;L.innerHTML='';vis=sorted();
 vis.forEach(i=>{const e=document.createElement('div');e.className='it';e.tabIndex=0;e.draggable=!coarse;e.dataset.n=i.n;
  const ic=document.createElement('span');ic.className='ic';ic.innerHTML=icon(i);
  const nm=document.createElement('span');nm.className='nm';nm.textContent=i.n;
  const m=document.createElement('span');m.className='m';m.textContent=i.d?'':size(i.s);
  const d=document.createElement('span');d.className='d';d.textContent=fdate(i.m);
  e.append(ic,nm,m,d);L.appendChild(e)});
 if(!vis.length)L.innerHTML='<div class="empty">Тека порожня</div>';
 paint()}
function paint(){document.querySelectorAll('#list .it').forEach(e=>{const n=e.dataset.n;e.classList.toggle('sel',sel.has(n));
  e.classList.toggle('cut',!!clip&&clip.mode==='cut'&&clip.items.includes(J(cwd,n)))});
 $('cnt').textContent='Елементів: '+vis.length+(sel.size?' · Вибрано: '+sel.size:'')+(clip?' · У буфері: '+clip.items.length+(clip.mode==='cut'?' (переміщення)':' (копіювання)'):'');
 buttons()}

/* ---- дії ---- */
const one=()=>sel.size===1?items.find(i=>i.n===[...sel][0]):null;
const A={
 newdir:['Нова тека',()=>true,newDir],
 newfile:['Новий файл',()=>true,newFile],
 upload:['Завантажити',()=>true,()=>$('fu').click()],
 open:['Відкрити',()=>sel.size===1,()=>opn([...sel][0])],
 copy:['Копіювати',()=>sel.size>0,()=>setClip('copy')],
 cut:['Вирізати',()=>sel.size>0,()=>setClip('cut')],
 paste:['Вставити',()=>!!clip,()=>paste(cwd)],
 pastein:['Вставити в теку',()=>!!clip&&!!one()&&one().d,()=>paste(J(cwd,[...sel][0]))],
 rename:['Перейменувати',()=>sel.size===1,rename],
 dl:['Скачати',()=>sel.size===1,()=>dlp(J(cwd,[...sel][0]))],
 del:['Видалити',()=>sel.size>0,del],
 zip:['Стиснути',()=>sel.size>0,zip],
 unzip:['Розпакувати',()=>!!one()&&!one().d&&/\.zip$/i.test(one().n),unzip],
 all:['Вибрати все',()=>vis.length>0,selAll]};
const TB=['newdir','newfile','upload','|','copy','cut','paste','|','rename','dl','del','|','zip','unzip'];
const run=k=>{if(A[k][1]())A[k][2]()};
function buildTb(){const t=$('tb');TB.forEach(k=>{if(k==='|'){t.appendChild(document.createElement('i'));return}
 const b=document.createElement('button');b.id='t-'+k;b.textContent=A[k][0];if(k==='del')b.className='dg';b.onclick=()=>run(k);t.appendChild(b)})}
function buttons(){TB.forEach(k=>{if(k!=='|')$('t-'+k).disabled=!A[k][1]()});$('back').disabled=!hist.length;$('fwd').disabled=!fwd.length;$('up').disabled=cwd==='/'}
function setClip(m){clip={mode:m,items:[...sel].map(n=>J(cwd,n))};paint();toast((m==='cut'?'Вирізано: ':'Скопійовано: ')+clip.items.length)}
async function paste(dest){if(!clip)return;const r=await api(clip.mode==='cut'?'move':'copy',{items:clip.items,dest});
 if(r){if(clip.mode==='cut')clip=null;toast(r.msg);ld(cwd)}}
async function moveTo(a,dest,cp){const r=await api(cp?'copy':'move',{items:a,dest});if(r){toast(r.msg);ld(cwd)}}
async function newDir(){const n=prompt('Назва нової теки:','Нова тека');if(!n)return;if(await api('mkdir',{dir:cwd,name:n})){await ld(cwd);sel=new Set([n]);paint()}}
async function newFile(){const n=prompt('Назва нового файлу:','новий.txt');if(!n)return;if(await api('touch',{dir:cwd,name:n})){await ld(cwd);sel=new Set([n]);paint()}}
async function rename(){const o=[...sel][0],n=prompt('Нова назва:',o);if(!n||n===o)return;if(await api('rename',{src:J(cwd,o),name:n})){await ld(cwd);sel=new Set([n]);paint()}}
async function del(){const a=[...sel];if(!confirm(a.length===1?'Видалити «'+a[0]+'»? Це назавжди.':'Видалити вибране ('+a.length+')? Це назавжди.'))return;
 const r=await api('delete',{items:a.map(n=>J(cwd,n))});if(r){toast(r.msg);ld(cwd)}}
async function zip(){const r=await api('zip',{items:[...sel].map(n=>J(cwd,n)),dir:cwd});if(r){toast(r.msg);ld(cwd)}}
async function unzip(){const r=await api('unzip',{src:J(cwd,[...sel][0])});if(r){toast(r.msg);ld(cwd)}}
function selAll(){sel=new Set(vis.map(i=>i.n));paint()}
function dlp(p){const a=document.createElement('a');a.href='/api/dl?p='+encodeURIComponent(p);a.download='';document.body.appendChild(a);a.click();a.remove()}
function upload(files,dest){if(!files.length)return;const fd=new FormData();fd.append('dir',dest||cwd);for(const f of files)fd.append('f',f,f.name);
 const x=new XMLHttpRequest();x.open('POST','/api/upload');x.setRequestHeader('X-CSRF',CFG.csrf);
 x.upload.onprogress=e=>{if(e.lengthComputable)$('msg').textContent='Завантаження '+Math.round(e.loaded/e.total*100)+'%'};
 x.onload=()=>{$('msg').textContent='';let j={};try{j=JSON.parse(x.responseText)}catch(e){}
  toast(x.status===200?(j.msg||'Готово'):(j.error||'Помилка завантаження ('+x.status+')'));ld(cwd)};
 x.onerror=()=>{$('msg').textContent='';toast('Помилка мережі')};x.send(fd)}

/* ---- відкриття файлів ---- */
async function opn(n){const i=items.find(x=>x.n===n);if(!i)return;if(i.d){go(J(cwd,n));return}
 const p=J(cwd,n),x=ext(n);if(IMG.test(x)||AV.test(x)){preview(n,p,x);return}
 const r=await fetch('/api/read?p='+encodeURIComponent(p));let j={};try{j=await r.json()}catch(e){}
 if(!r.ok){if(j.bin){if(confirm((j.error||'Не текстовий файл')+'. Скачати?'))dlp(p)}else toast(j.error||'Помилка');return}
 edP=p;edDirty=false;$('et').textContent=n;$('es').textContent=par(p);$('ea').value=j.text;$('esv').disabled=true;$('ov').classList.add('show');$('ea').focus()}
function preview(n,p,x){const src='/api/dl?i=1&p='+encodeURIComponent(p);const el=document.createElement(IMG.test(x)?'img':(/^(mp3|ogg|wav|m4a|flac)$/.test(x)?'audio':'video'));
 el.src=src;if(el.tagName!=='IMG')el.controls=true;$('pvb').innerHTML='';$('pvb').appendChild(el);$('pt').textContent=n;$('ps').textContent=par(p);$('pv').classList.add('show')}
async function saveEd(){const r=await fetch('/api/write',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF':CFG.csrf},body:JSON.stringify({p:edP,text:$('ea').value})});
 if(r.ok){edDirty=false;$('esv').disabled=true;toast('Збережено')}else{let j={};try{j=await r.json()}catch(e){}toast(j.error||'Помилка збереження')}}
function closeOv(){if($('ov').classList.contains('show')&&edDirty&&!confirm('Є незбережені зміни. Закрити без збереження?'))return;
 edDirty=false;$('ov').classList.remove('show');$('pv').classList.remove('show');$('pvb').innerHTML=''}

/* ---- меню та виділення ---- */
function hideMenu(){$('cm').style.display='none'}
function menu(x,y,onItem){const m=$('cm');m.innerHTML='';
 const keys=onItem?['open','|','copy','cut','paste','pastein','|','rename','dl','zip','unzip','|','del']:['newdir','newfile','upload','|','paste','all'];
 keys.forEach(k=>{if(k==='|'){m.appendChild(document.createElement('hr'));return}
  const ok=A[k][1]();if(!ok&&(k==='unzip'||k==='pastein'||k==='open'||k==='dl'))return;
  const b=document.createElement('button');b.textContent=A[k][0];b.disabled=!ok;if(k==='del')b.className='dg';b.onclick=()=>{hideMenu();run(k)};m.appendChild(b)});
 m.style.display='block';const w=m.offsetWidth,h=m.offsetHeight;
 m.style.left=Math.max(4,Math.min(x,innerWidth-w-4))+'px';m.style.top=Math.max(4,Math.min(y,innerHeight-h-4))+'px'}
function range(n){const nm=vis.map(i=>i.n),a=nm.indexOf(anchor),b=nm.indexOf(n);if(a<0){sel=new Set([n]);anchor=n;return}
 const s=Math.min(a,b),e=Math.max(a,b);sel=new Set(nm.slice(s,e+1))}
const toggle=n=>{sel.has(n)?sel.delete(n):sel.add(n);anchor=n};
const V=$('v-files');
V.addEventListener('click',e=>{const el=e.target.closest('.it');if(lp){lp=false;return}
 if(!el){sel=new Set();paint();return}const n=el.dataset.n;
 if(e.ctrlKey||e.metaKey||(coarse&&sel.size))toggle(n);
 else if(e.shiftKey&&anchor)range(n);
 else if(coarse){opn(n);return}
 else{sel=new Set([n]);anchor=n}
 paint()});
V.addEventListener('dblclick',e=>{const el=e.target.closest('.it');if(el&&!coarse)opn(el.dataset.n)});
V.addEventListener('contextmenu',e=>{e.preventDefault();if(coarse)return;const el=e.target.closest('.it');
 if(el){if(!sel.has(el.dataset.n)){sel=new Set([el.dataset.n]);anchor=el.dataset.n;paint()}}else{sel=new Set();paint()}
 menu(e.clientX,e.clientY,!!el)});
V.addEventListener('pointerdown',e=>{if(e.pointerType!=='touch')return;const el=e.target.closest('.it'),x=e.clientX,y=e.clientY;
 lpT=setTimeout(()=>{lp=true;if(el&&!sel.has(el.dataset.n)){sel=new Set([el.dataset.n]);anchor=el.dataset.n;paint()}menu(x,y,!!el)},450)});
['pointerup','pointermove','pointercancel'].forEach(t=>V.addEventListener(t,()=>{clearTimeout(lpT);if(t==='pointerup')setTimeout(()=>lp=false,60)}));
document.addEventListener('pointerdown',e=>{if(!e.target.closest('.cm'))hideMenu()});
/* перетягування */
const tgt=e=>{const el=e.target.closest('.it');if(!el)return null;const i=items.find(x=>x.n===el.dataset.n);return i&&i.d?el:null};
const clearOver=()=>document.querySelectorAll('.over,.drop').forEach(x=>x.classList.remove('over','drop'));
V.addEventListener('dragstart',e=>{const el=e.target.closest('.it');if(!el)return;if(!sel.has(el.dataset.n)){sel=new Set([el.dataset.n]);paint()}
 drag=[...sel].map(n=>J(cwd,n));e.dataTransfer.effectAllowed='copyMove';e.dataTransfer.setData('text/plain',drag.join('\n'))});
V.addEventListener('dragend',()=>{drag=null;clearOver()});
V.addEventListener('dragover',e=>{e.preventDefault();clearOver();const t=tgt(e);if(drag){if(t&&!sel.has(t.dataset.n))t.classList.add('over')}else V.classList.add('drop')});
V.addEventListener('dragleave',e=>{if(!V.contains(e.relatedTarget))clearOver()});
V.addEventListener('drop',e=>{e.preventDefault();const t=tgt(e);clearOver();
 if(drag){if(t&&!sel.has(t.dataset.n))moveTo(drag,J(cwd,t.dataset.n),e.ctrlKey);drag=null}
 else if(e.dataTransfer.files.length)upload(e.dataTransfer.files,t?J(cwd,t.dataset.n):cwd)});
document.addEventListener('keydown',e=>{
 if(e.key==='Escape'){hideMenu();closeOv();return}
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='s'&&$('ov').classList.contains('show')){e.preventDefault();if(!$('esv').disabled)saveEd();return}
 if(view!=='files'||document.querySelector('.ov.show')||/INPUT|TEXTAREA|SELECT/.test(e.target.tagName))return;
 const c=e.ctrlKey||e.metaKey,k=e.key.toLowerCase();let m=null;
 if(c&&k==='c')m='copy';else if(c&&k==='x')m='cut';else if(c&&k==='v')m='paste';else if(c&&k==='a')m='all';
 else if(e.key==='Delete')m='del';else if(e.key==='F2')m='rename';else if(e.key==='Enter')m='open';
 if(m){e.preventDefault();run(m);return}
 if(c&&k==='h'){e.preventDefault();showHid=!showHid;render()}
 else if(e.key==='Backspace'||(e.altKey&&e.key==='ArrowUp')){e.preventDefault();if(cwd!=='/')go(par(cwd))}
 else if(e.altKey&&e.key==='ArrowLeft')$('back').click();else if(e.altKey&&e.key==='ArrowRight')$('fwd').click()});

/* ---- розділи панелі ---- */
function setView(v){if(!(v in TITLES))v='files';view=v;
 document.querySelectorAll('.pane').forEach(p=>p.hidden=p.id!=='v-'+v);V.hidden=v!=='files';$('win').classList.toggle('nf',v!=='files');
 crumbs();mark();if(v==='wifi')wifi();if(v==='stat')stat();else clearTimeout(stT);if(v==='lte')lte();else clearTimeout(lteT);if(v==='wear')wear();else clearTimeout(wrT)}
async function wifi(){$('wmode').textContent='…';let j;try{j=await (await fetch('/api/wifi')).json()}catch(e){$('wmode').textContent='немає даних';return}
 $('wmode').textContent=j.ap?'точка доступу':'клієнт, IP '+j.ip;const s=$('wssid');s.innerHTML='';
 j.nets.forEach(a=>{const o=document.createElement('option');o.value=a[0];o.textContent=a[0]+'  ('+a[1]+'%)';s.appendChild(o)})}

/* ---- запуск ---- */
buildTb();
document.querySelectorAll('.pl[data-p]').forEach(b=>{b.onclick=()=>enter(b);b.ondragover=e=>{if(drag){e.preventDefault();b.classList.add('over')}};b.ondragleave=()=>b.classList.remove('over');
 b.ondrop=e=>{if(drag){e.preventDefault();b.classList.remove('over');moveTo(drag,b.dataset.p,e.ctrlKey)}}});
document.querySelectorAll('.pl[data-v]').forEach(b=>b.onclick=()=>{location.hash='#'+b.dataset.v});
window.addEventListener('hashchange',()=>setView(location.hash.slice(1)));
$('back').onclick=()=>{if(hist.length){fwd.push(cwd);ld(hist.pop())}};
$('fwd').onclick=()=>{if(fwd.length){hist.push(cwd);ld(fwd.pop())}};
$('up').onclick=()=>go(par(cwd));$('rf').onclick=()=>ld(cwd);
$('vm').onclick=()=>{mode=mode==='grid'?'lst':'grid';ls.s('mode',mode);render()};
$('hid').onclick=()=>{showHid=!showHid;render()};
$('fu').onchange=e=>{upload(e.target.files);e.target.value=''};
$('ea').oninput=()=>{edDirty=true;$('esv').disabled=false};
$('esv').onclick=saveEd;$('ec').onclick=closeOv;$('pc').onclick=closeOv;
$('ov').addEventListener('click',e=>{if(e.target.id==='ov')closeOv()});$('pv').addEventListener('click',e=>{if(e.target.id==='pv')closeOv()});
function tick(){$('clock').textContent=new Date().toLocaleString('uk-UA',{weekday:'short',day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'})}
tick();setInterval(tick,30000);

let stT=null;
const esc=x=>String(x).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmt=n=>n>=1073741824?(n/1073741824).toFixed(1)+' ГБ':n>=1048576?(n/1048576).toFixed(0)+' МБ':n>=1024?(n/1024).toFixed(0)+' КБ':Math.round(n)+' Б';
const pb=(label,p,txt,inv)=>'<div class=sb><div class=sbh><span>'+esc(label)+'</span><b>'+txt+'</b></div><div class=sbt><i class="'+(inv?(p<25?'hi':p<50?'mid':''):(p>90?'hi':p>75?'mid':''))+'" style="width:'+Math.min(100,p)+'%"></i></div></div>';
const upt=sec=>{const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60);return (d?d+' д ':'')+h+' г '+m+' хв'};
async function stat(){clearTimeout(stT);if(view!=='stat')return;let j;
 try{j=await (await fetch('/api/stats')).json()}catch(e){stT=setTimeout(stat,5000);return}
 const pc=(u,t)=>t?Math.round(100*u/t):0,mu=j.mem_total-j.mem_avail;
 let h='<div class=card>'+pb('Процесор ('+j.cores+' ядра)',j.cpu,j.cpu+'%')+pb('Пам’ять',pc(mu,j.mem_total),fmt(mu)+' / '+fmt(j.mem_total)+' · '+pc(mu,j.mem_total)+'%');
 if(j.swap_total)h+=pb('Підкачка',pc(j.swap_used,j.swap_total),fmt(j.swap_used)+' / '+fmt(j.swap_total));
 h+='</div><div class=card><div class=sgrid>'
  +'<div class=st><small>Навантаження 1 / 5 / 15 хв</small><b>'+j.load.map(x=>x.toFixed(2)).join(' / ')+'</b></div>'
  +'<div class=st><small>Працює</small><b>'+upt(j.uptime)+'</b></div>'
  +j.temps.map(t=>'<div class=st><small>Температура · '+esc(t.n)+'</small><b>'+t.t+' °C</b></div>').join('')+'</div></div>';
 h+='<div class=card><h3>Диск</h3>'+j.disks.map(d=>pb(d.mnt,pc(d.used,d.total),fmt(d.used)+' / '+fmt(d.total)+' · '+pc(d.used,d.total)+'%')).join('')
  +'<small>Сайти займають: '+fmt(j.sites_bytes)+'</small></div>';
 if(j.net.length)h+='<div class=card><h3>Мережа</h3><table class=tbl><tr><th>Інтерфейс</th><th></th><th>↓ зараз</th><th>↑ зараз</th><th>↓ всього</th><th>↑ всього</th></tr>'
  +j.net.map(n=>'<tr><td>'+esc(n.n)+'</td><td></td><td>'+fmt(n.rxs)+'/с</td><td>'+fmt(n.txs)+'/с</td><td>'+fmt(n.rx)+'</td><td>'+fmt(n.tx)+'</td></tr>').join('')+'</table></div>';
 h+='<div class=card><h3>Процеси</h3>'+(j.procs.length?'<table class=tbl><tr><th>PID</th><th>Назва</th><th>CPU</th><th>Пам’ять</th></tr>'
  +j.procs.map(p=>'<tr><td>'+p.pid+'</td><td>'+esc(p.n)+'</td><td>'+p.cpu+'%</td><td>'+fmt(p.mem)+'</td></tr>').join('')+'</table>':'<small>Збираю дані…</small>')+'</div>';
 h+='<div class=card><h3>Служби</h3>'+j.svc.map(x=>'<span class="svc '+(x.s==='active'?'ok':x.s==='off'?'':'bad')+'">'+esc(x.n)+' · '+esc(x.s==='off'?'вимкнено':x.s)+'</span>').join('')+'</div>';
 $('statbox').innerHTML=h;stT=setTimeout(stat,3000)}

let lteT=null,lteInit=false;
const MS={failed:'помилка',unknown:'невідомо',initializing:'ініціалізація',locked:'SIM заблоковано',disabled:'вимкнений',enabled:'увімкнений',searching:'пошук мережі',registered:'зареєстрований у мережі, але без передачі даних',connecting:'підключення…',connected:'підключено',disconnecting:'відключення…'};
const rate=(v,a,b,c)=>v==null?'—':v>=a?'відмінний':v>=b?'добрий':v>=c?'слабкий':'поганий';
async function lte(){clearTimeout(lteT);if(view!=='lte')return;let m,t;
 try{[m,t]=await Promise.all([fetch('/api/modem').then(r=>r.json()),fetch('/api/traffic').then(r=>r.json())])}catch(e){lteT=setTimeout(lte,6000);return}
 if(!lteInit){$('tl-limit').value=t.set.limit_gb;$('tl-day').value=t.set.start_day;$('tl-pf').value=t.set.prefixes;lteInit=true}
 let h='<div class=card><h3>Модем</h3>';
 if(!m.ok)h+='<small>'+esc(m.err)+'</small>';
 else{h+=pb('Якість сигналу',m.quality,m.quality+'%',1)+'<div class=sgrid>'
  +'<div class=st><small>Стан</small><b>'+esc(MS[m.state]||m.state||'—')+'</b></div>'
  +'<div class=st><small>Оператор</small><b>'+esc(m.operator||'—')+'</b></div>'
  +'<div class=st><small>Технологія</small><b>'+esc((m.tech||[]).join(', ').toUpperCase()||'—')+'</b></div>'
  +(m.rsrp!=null?'<div class=st><small>RSRP (рівень)</small><b>'+m.rsrp+' dBm · '+rate(m.rsrp,-85,-100,-110)+'</b></div>':'')
  +(m.rsrq!=null?'<div class=st><small>RSRQ (якість)</small><b>'+m.rsrq+' dB</b></div>':'')
  +(m.snr!=null?'<div class=st><small>SNR</small><b>'+m.snr+' dB</b></div>':'')
  +'</div>'+(m.model?'<small>'+esc(m.model)+'</small>':'')}
 const off=m.radio==='disabled'||m.state==='disabled';
 h+='<button class="b'+(off?'':' g')+'" type=button onclick="mpower('+(off?'true':'false')+')">'+(off?'Увімкнути 4G':'Вимкнути 4G')+'</button></div>';
 const lim=t.set.limit_gb*1073741824,per=t.period[0]+t.period[1];
 h+='<div class=card><h3>Трафік SIM-картки</h3><div class=sgrid>'
  +'<div class=st><small>Сьогодні</small><b>↓ '+fmt(t.today[0])+' · ↑ '+fmt(t.today[1])+'</b></div>'
  +'<div class=st><small>Період з '+esc(t.period_start)+'</small><b>'+fmt(per)+'</b><small>↓ '+fmt(t.period[0])+' · ↑ '+fmt(t.period[1])+'</small></div></div>';
 if(lim>0){const p=Math.round(100*per/lim);h+=pb('Ліміт '+t.set.limit_gb+' ГБ',p,fmt(per)+' / '+t.set.limit_gb+' ГБ · '+p+'%')+(p>=90?'<small>⚠️ Майже вичерпано ліміт тарифу</small>':'')}
 h+='</div><div class=card><h3>Останні 14 днів</h3><table class=tbl><tr><th>Дата</th><th></th><th>↓</th><th>↑</th><th>Разом</th></tr>'
  +t.days.map(d=>'<tr><td>'+esc(d.d)+'</td><td></td><td>'+fmt(d.rx)+'</td><td>'+fmt(d.tx)+'</td><td>'+fmt(d.rx+d.tx)+'</td></tr>').join('')+'</table>';
 const o=Object.keys(t.other);
 if(o.length)h+='<small>Інші інтерфейси сьогодні: '+o.map(n=>esc(n)+' '+fmt(t.other[n][0]+t.other[n][1])).join(' · ')+'</small>';
 $('ltebox').innerHTML=h+'</div>';lteT=setTimeout(lte,5000)}
async function mpower(on){
 if(!on&&!confirm('Вимкнути 4G? Якщо інтернет іде через SIM-картку, він зникне (разом із тунелем Cloudflare).'))return;
 toast(on?'Вмикаю 4G…':'Вимикаю 4G…');
 try{const r=await (await fetch('/api/modem/power',{method:'POST',headers:{'X-CSRF':CFG.csrf,'Content-Type':'application/json'},body:JSON.stringify({on})})).json();
  toast(r.ok?(on?'4G увімкнено':'4G вимкнено'):'❌ '+r.err)}catch(e){toast('❌ Помилка зв’язку з панеллю')}
 lte()}

let wrT=null;
async function wear(){clearTimeout(wrT);if(view!=='wear')return;let j;
 try{j=await (await fetch('/api/wear')).json()}catch(e){wrT=setTimeout(wear,6000);return}
 let h='<div class=card><h3>Стан флешки</h3>'+(j.life?'<div class=sgrid><div class=st><small>Знос чипа (оцінка виробника, тип A / B)</small><b>'+esc(j.life)+'</b></div><div class=st><small>Резервні блоки</small><b>'+esc(j.eol)+'</b></div></div>'
  :'<small>Ця флешка не повідомляє знос (немає life_time у sysfs). Орієнтуйся на обсяг запису нижче.</small>')+'</div>';
 h+='<div class=card><h3>Запис на диск</h3><div class=sgrid><div class=st><small>Сьогодні</small><b>'+fmt(j.today)+'</b></div>'
  +'<div class=st><small>Від останнього завантаження</small><b>'+fmt(j.boot)+'</b></div>'
  +'<div class=st><small>Середнє за добу ('+j.ndays+' дн.)</small><b>'+fmt(j.avg)+'</b></div>'
  +'<div class=st><small>Зараз</small><b>'+fmt(j.rate)+'/с</b></div></div>'
  +'<table class=tbl><tr><th>День</th><th></th><th></th><th>Записано</th></tr>'+j.week.map((v,i)=>{const d=new Date(Date.now()-i*864e5);return '<tr><td>'+d.toLocaleDateString('uk-UA')+'</td><td></td><td></td><td>'+fmt(v)+'</td></tr>'}).join('')+'</table>'
  +'<small>Орієнтир: малі eMMC/NAND витримують десятки терабайтів запису, тож кілька сотень МБ на добу це роки роботи. Тривожний сигнал це десятки ГБ на добу або знос чипа вище 50%.</small></div>';
 h+='<div class=card><h3>Хто пише на диск</h3>'+(j.procs.length?'<table class=tbl><tr><th>PID</th><th>Процес</th><th>Зараз</th><th>Усього</th></tr>'
  +j.procs.map(p=>'<tr><td>'+p.pid+'</td><td title="'+esc(p.cmd)+'">'+esc(p.n)+'</td><td>'+fmt(p.rate)+'/с</td><td>'+fmt(p.total)+'</td></tr>').join('')+'</table>':'<small>Збираю дані…</small>')+'</div>';
 const a=j.acts,row=(k,t,d,on,ok)=>`<div class=row2><div><b>${t}</b><small>${d}</small></div><button class="b ${on?'g':''}" ${ok===false?'disabled':''} onclick="wact('${k}',${!on})">${on?'Скасувати':'Увімкнути'}</button></div>`;
 h+='<div class=card><h3>Зменшити запис</h3>'
  +row('journal','Журнали systemd у пам’яті','Зараз на флешці: '+fmt(j.sizes.journal)+' (усього в /var/log: '+fmt(j.sizes.varlog)+'). Після увімкнення журнали живуть лише в RAM (до 16 МБ) і зникають після перезавантаження.',a.journal)
  +row('nginx','nginx без журналу доступу','Кожен запит до сайту зараз дописується у файл. Буде вимкнено журнал доступу, а в журнал помилок лише критичні.',a.nginx)
  +row('noatime','Не оновлювати час доступу до файлів (noatime)','Кожне читання файлу інакше іноді дає запис метаданих. Вмикається службою systemd при кожному завантаженні, /etc/fstab не змінюється.',a.noatime)
  +'</div>';
 $('wearbox').innerHTML=h;wrT=setTimeout(wear,5000)}
async function wact(k,on){
 if(on&&k==='journal'&&!confirm('Журнали systemd зберігатимуться лише в пам’яті й зникатимуть після перезавантаження. Продовжити?'))return;
 toast('Застосовую…');
 try{const r=await (await fetch('/api/wear/'+k,{method:'POST',headers:{'X-CSRF':CFG.csrf,'Content-Type':'application/json'},body:JSON.stringify({on})})).json();toast(r.ok?r.msg:'❌ '+r.err)}
 catch(e){toast('❌ Помилка зв’язку з панеллю')}
 wear()}
async function saveTr(){const r=await (await fetch('/api/traffic/settings',{method:'POST',headers:{'X-CSRF':CFG.csrf,'Content-Type':'application/json'},
 body:JSON.stringify({limit_gb:$('tl-limit').value,start_day:$('tl-day').value,prefixes:$('tl-pf').value})})).json();
 toast(r.ok?'Збережено':r.err);if(r.ok)lte()}
async function restore(){const f=$('bkf').files[0];if(!f)return toast('Вибери файл копії');
 if(!confirm('Відновити з копії? Сайти з тими самими назвами буде замінено.'))return;
 const fd=new FormData();fd.append('f',f);document.querySelectorAll('#v-bak .rp:checked').forEach(c=>fd.append('p',c.value));
 let r;try{r=await (await fetch('/api/restore',{method:'POST',headers:{'X-CSRF':CFG.csrf},body:fd})).json()}catch(e){return toast('Не вдалося завантажити файл')}
 if(!r.ok)return toast(r.err);pollRestore()}
async function pollRestore(){const pre=$('rlog');pre.hidden=false;let j;
 try{j=await (await fetch('/api/restore/status')).json()}catch(e){setTimeout(pollRestore,3000);return}
 pre.textContent=j.log.join('\n');pre.scrollTop=pre.scrollHeight;if(j.run)setTimeout(pollRestore,2000);else if(view==='sites')location.reload()}
function showMsg(m){if(m.length>110||m.indexOf('\n')>=0){$('rp').textContent=m;$('rp').className=/^(❌|Помилка|Не )/.test(m)?'bad':'';$('rs').classList.add('show')}else toast(m)}
async function enter(b){if(b.dataset.full&&!CFG.full){if(!confirm('Повний доступ до файлової системи від імені root. Неправильне видалення може зламати систему. Продовжити?'))return;
 try{await fetch('/api/full',{method:'POST',headers:{'X-CSRF':CFG.csrf}});CFG.full=true}catch(e){return toast('Не вдалося увімкнути')}}go(b.dataset.p)}
$('rc').onclick=()=>$('rs').classList.remove('show');
$('rs').addEventListener('click',e=>{if(e.target.id==='rs')$('rs').classList.remove('show')});
(async()=>{setView(location.hash.slice(1));if(!(await ld(CFG.home)))await ld('/srv/sites');if(CFG.must){location.hash='#sys-acc';CFG.msg=CFG.msg||'Змініть логін і пароль, щоб продовжити.'}if(CFG.msg)showMsg(CFG.msg)})();
'''

LOGIN = """<!doctype html><html lang=uk><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover"><title>OpenStick</title>
<style>{{css|safe}}</style></head><body><div class=desk><div class="win login">
<h2>OpenStick</h2>{% if msg %}<p class=err>{{msg}}</p>{% endif %}
<form method=post action=/login><input name=u placeholder=Логін autofocus autocapitalize=none><input type=password name=p placeholder=Пароль>
<button class=b>Увійти</button></form></div></div></body></html>"""

PAGE = """<!doctype html><html lang=uk><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover"><title>OpenStick · Файли</title>
<style>{{css|safe}}</style></head><body>
<div class=top><span>{{host_name}}</span><span id=clock></span><a href=/logout>Вийти</a></div>
<div class=desk><div class=win id=win>
 <div class=hb>
  <div class="grp fonly"><button class=ib id=back title="Назад (Alt+←)" aria-label=Назад><svg viewBox="0 0 16 16"><path d="M10 3 5 8l5 5"/></svg></button>
  <button class=ib id=fwd title="Уперед (Alt+→)" aria-label=Уперед><svg viewBox="0 0 16 16"><path d="m6 3 5 5-5 5"/></svg></button></div>
  <button class="ib fonly" id=up title="Вгору (Backspace)" aria-label=Вгору><svg viewBox="0 0 16 16"><path d="M3 10l5-5 5 5"/></svg></button>
  <div class=path id=path></div>
  <button class="ib fonly" id=rf title=Оновити>⟳</button>
  <button class="ib fonly" id=hid title="Приховані файли (Ctrl+H)">.*</button>
  <button class="ib fonly" id=vm title="Список / плитки">☰</button>
 </div>
 <div class=tb id=tb></div>
 <div class=cols>
  <nav class=side>
   <h3>Місця</h3>
   <button class=pl data-p="{{home}}">🏠 Домівка</button>
   <button class=pl data-p="/srv/sites">🌐 Файли сайтів</button>
   <button class=pl data-p="/var/log">📜 Журнали</button>
   <button class=pl data-p="/" data-full="1">💽 Файлова система</button>
   <h3>Панель</h3>
   <button class=pl data-v=stat>📊 Стан</button>
   <button class=pl data-v=lte>📡 4G і трафік</button>
   <button class=pl data-v=wifi>📶 Wi-Fi</button>
   <button class=pl data-v=sites>🚀 Сайти</button>
   <button class=pl data-v=cf>☁️ Cloudflare</button>
   <a class=pl href="http://{{host}}:7681" target=_blank rel=noopener title="Логін {{user}}, той самий пароль">⌨️ Термінал</a>
   <h3>Налаштування</h3>
   <button class=pl data-v=sys-acc>👤 Акаунт</button>
   <button class=pl data-v=sys-led>💡 Світлодіоди</button>
   <button class=pl data-v=wear>💽 Запис на флешку</button>
   <button class=pl data-v=bak>💾 Копії</button>
   <button class=pl data-v=sys-upd>⬆️ Оновлення</button>
   <button class=pl data-v=sys-sys>🖥️ Система</button>
  </nav>
  <div class=view id=v-files><div id=list class=grid></div></div>

  <div class="view pane" id=v-wifi hidden><h2>Wi-Fi</h2><div class=card>
   <p>Режим: <b id=wmode>…</b></p>
   <form method=post action=/wifi><input type=hidden name=csrf value="{{csrf}}">
   <select name=ssid id=wssid></select>
   <input name=manual placeholder="або назва мережі вручну">
   <input type=password name=pw placeholder="Пароль Wi-Fi">
   <button class=b>Підключитись</button></form>
   <small>Після підключення цей екран зникне. Підключи телефон до тієї ж мережі й відкрий
   http://{{host_name}}.local або IP з роутера. Якщо підключення не вдасться, точка доступу повернеться сама.</small></div></div>

  <div class="view pane" id=v-stat hidden><h2>Стан системи</h2><div id=statbox><div class=card>Збираю дані…</div></div></div>

  <div class="view pane" id=v-lte hidden><h2>4G і трафік</h2><div id=ltebox><div class=card>Збираю дані…</div></div>
  <div class=card><h3>Налаштування лічильника</h3>
   <label class=ms2>Ліміт тарифу, ГБ (0 = без ліміту) <input id=tl-limit type=number min=0 step=0.5></label>
   <label class=ms2>День початку розрахункового періоду (1–28) <input id=tl-day type=number min=1 max=28></label>
   <label class=ms2>Інтерфейси SIM-картки (початок назви, через кому) <input id=tl-pf placeholder="wwan,rmnet,ppp"></label>
   <button class=b type=button onclick="saveTr()">Зберегти</button>
   <small>Лічильник працює постійно, навіть коли ця сторінка закрита, і не втрачається після перезавантаження (при різкому вимкненні живлення можна втратити до п'яти хвилин даних: так на флешку пишеться рідше).</small></div></div>

  <div class="view pane" id=v-wear hidden><h2>Запис на флешку</h2><div id=wearbox><div class=card>Збираю дані…</div></div></div>

  <div class="view pane" id=v-bak hidden><h2>Резервні копії</h2>
  <div class=card><h3>Створити копію</h3><form method=get action=/api/backup>
   <label><input type=checkbox name=p value=sites checked> Сайти (без папок venv: вони створюються заново)</label>
   <label><input type=checkbox name=p value=panel checked> Налаштування панелі (світлодіоди, лічильник трафіку)</label>
   <label><input type=checkbox name=p value=wifi> Збережені Wi-Fi мережі <small>містять паролі від Wi-Fi, тримай архів у безпечному місці</small></label>
   <button class=b>Завантажити архів</button></form>
   <small>Логін і пароль панелі в копію не входять.</small></div>
  <div class=card><h3>Відновити з копії</h3>
   <input type=file id=bkf accept=".gz,.tgz,.tar">
   <label><input type=checkbox class=rp value=sites checked> Сайти</label>
   <label><input type=checkbox class=rp value=panel checked> Налаштування панелі</label>
   <label><input type=checkbox class=rp value=wifi> Wi-Fi мережі <small>після цього з'єднання може перемкнутися</small></label>
   <button class="b r" type=button onclick="restore()">Відновити</button>
   <small>Сайти з тими самими назвами будуть замінені. Для Flask-сайтів бібліотеки встановлюються заново, на флешці це може тривати кілька хвилин.</small>
   <pre id=rlog class=rlog hidden></pre></div></div>

  <div class="view pane" id=v-sites hidden><h2>Хостинг сайтів</h2><div class=card>
   {% for n,v in sites.items() %}<div class=srow><div class=site><span class="dot {{sstate[n]}}" title="{{ 'вимкнено' if v.off else ('працює' if sstate[n]=='active' else 'не відповідає') }}"></span><b>{{n}}</b><span class=tag>{{v.type}}</span>
    <a class="b g" href="http://{{host}}:{{v.port}}" target=_blank rel=noopener>:{{v.port}}</a>
    <button class="b g" type=button onclick="go('/srv/sites/{{n}}')">Файли</button>
    {% if v.type=='flask' %}<a class="b g" href="/log/{{n}}">Лог</a>
    <form method=post action="/restart/{{n}}"><input type=hidden name=csrf value="{{csrf}}"><button class="b g">Перезапустити</button></form>
    <button class="b g" type=button onclick="var d=this.closest('.srow').querySelector('.pipd');d.hidden=!d.hidden">Бібліотеки</button>{% endif %}
    <form method=post action="/sitepower/{{n}}"><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=on value="{{ 1 if v.off else 0 }}"><button class="b g">{{ 'Увімкнути' if v.off else 'Вимкнути' }}</button></form>
    <form method=post action=/sitedel onsubmit="return confirm('Видалити сайт?')"><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=name value="{{n}}"><button class="b r" title="Видалити сайт">✕</button></form></div>
    {% if v.type=='flask' %}<div class=pipd hidden><form method=post action="/pip/{{n}}"><input type=hidden name=csrf value="{{csrf}}"><input name=pk placeholder="flask requests==2.32.0 …">
    <button class=b name=act value=install>Встановити / оновити</button><button class="b r" name=act value=uninstall>Видалити пакети</button>
    <button class="b g" name=act value=req>З requirements.txt</button><button class="b g" name=act value=freeze>Показати встановлені</button>
    <button class="b g" name=act value=rebuild onclick="return confirm('Перестворити venv з нуля?')">Перестворити venv</button></form></div>{% endif %}</div>
    {% else %}<p>Сайтів ще немає.</p>{% endfor %}</div>
   <div class=card><form method=post action=/upload enctype=multipart/form-data><input type=hidden name=csrf value="{{csrf}}">
   <input name=name placeholder="назва (a-z, 0-9, -)" required>
   <input type=file name=zip accept=.zip required>
   <input name=entry placeholder="Flask: модуль:змінна (за замовч. app:app)">
   <button class=b>Завантажити та запустити</button></form>
   <small>Архів із app.py = Flask. Інакше статичний сайт (index.html).</small></div></div>

  <div class="view pane" id=v-cf hidden><h2>Cloudflare Tunnel</h2><div class=card>
   <p>Стан: <b>{{cf}}</b></p>
   <form method=post action=/cf><input type=hidden name=csrf value="{{csrf}}">
   <input name=t placeholder="Встав токен або команду з Cloudflare" required>
   <button class=b>Встановити / оновити</button></form>
   {% if cf=='active' %}<form method=post action=/cf/remove><input type=hidden name=csrf value="{{csrf}}"><button class="b r">Видалити тунель</button></form>{% endif %}</div></div>

  <div class="view pane" id=v-sys-acc hidden><h2>Акаунт</h2><div class=card><form method=post action=/settings/account><input type=hidden name=csrf value="{{csrf}}">
   <input type=password name=cur placeholder="Поточний пароль" required>
   <input name=login value="{{login}}" placeholder="Новий логін" autocapitalize=none required>
   <input type=password name=pw placeholder="Новий пароль (від 6 символів)" required>
   <input type=password name=pw2 placeholder="Повтори новий пароль" required>
   <label><input type=checkbox name=linux value=1> Також змінити пароль Linux-користувача {{user}} (SSH)</label>
   <button class=b>Зберегти</button></form>
   <small>Ті самі дані діють для веб-терміналу. Забув пароль? По SSH виконай <code>sudo python3 /opt/portal/portal.py reset</code>: логін і пароль стануть admin / admin, а панель одразу попросить їх змінити.</small></div>
  </div>
  <div class="view pane" id=v-sys-led hidden><h2>Світлодіоди</h2><div class=card><h3>Що показує світлодіод</h3>
   {% for l in leds %}<form method=post action=/settings/ledrole class=ledf><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=n value="{{l.name}}">
   <b>{{l.name}}</b>
   <select name=role>{% for k,t in [('manual','Вручну (налаштування нижче)'),('cpu','Навантаження процесора'),('wifi','Стан Wi-Fi'),('lte','Стан 4G'),('traffic','Мережевий трафік'),('sites','Стан сайтів'),('temp','Температура (тривога)')] %}<option value="{{k}}"{{ ' selected' if roles.get(l.name,'manual')==k else '' }}>{{t}}</option>{% endfor %}</select>
   <button class="b g">Застосувати</button></form>{% else %}<small>Світлодіодів у /sys/class/leds не знайдено.</small>{% endfor %}
   <form method=post action=/settings/ledrole><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=preset value=std><button class=b>Стандартна індикація: червоний = процесор, зелений = Wi-Fi, синій = 4G</button></form>
   <small><b>Процесор:</b> чим більше навантаження, тим швидше блимає. <b>Wi-Fi:</b> горить = підключено, повільно блимає = режим точки доступу, швидко = немає зв'язку. <b>4G:</b> горить = підключено, блимає = пошук мережі, вимкнений = 4G вимкнено. <b>Трафік:</b> чим більше даних, тим швидше блимає. <b>Сайти:</b> горить = усі працюють, швидко блимає = якийсь сайт не відповідає. <b>Температура:</b> гасне, а від 60 °C повільно блимає, від 70 °C швидко.</small></div>
  <div class=card><h3>Нічний режим</h3><form method=post action=/settings/ledquiet class=presetf><input type=hidden name=csrf value="{{csrf}}">
   <label class=ms><input type=checkbox name=on value=1{{ ' checked' if quiet.on else '' }}> увімкнено</label>
   <label class=ms>з <input type=time name=from value="{{quiet['from']}}"></label><label class=ms>до <input type=time name=to value="{{quiet['to']}}"></label>
   <button class=b>Зберегти</button></form>
   <small>У цей час усі світлодіоди вимкнені, потім вони повертаються до попереднього режиму.</small></div>
  <h3 style="margin:14px 0 8px;font-size:.95rem">Вручну</h3><div class=card>
   <form method=post action=/settings/ledpreset class=presetf><input type=hidden name=csrf value="{{csrf}}">
   <select name=combo><option value=off>Вимкнути все</option><option value=red>Червоний</option><option value=green>Зелений</option><option value=blue>Синій</option>
   <option value=yellow>Жовтий</option><option value=cyan>Блакитний</option><option value=purple>Фіолетовий</option><option value=white>Білий</option></select>
   <select name=m><option value=on>Світиться</option><option value=blink>Блимає</option></select><button class=b>Застосувати</button></form>
   {% for l in leds %}<form method=post action=/settings/led class=ledf><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=n value="{{l.name}}">
   <b>{{l.name}}</b> <small>{{l.trig}} · {{l.b}}/{{l.max}}</small>
   <select name=mode><option value=off>Вимкнено</option><option value=on>Увімкнено</option><option value=blink>Блимання</option>{% if l.max|int>1 %}<option value=level>Яскравість</option>{% endif %}{% for t in l.trigs if t not in ('none','timer') %}<option>{{t}}</option>{% endfor %}</select>
   <label class=ms>світить, мс <input name=on type=number min=0 value=500></label><label class=ms>гасне, мс <input name=off type=number min=0 value=500></label>
   {% if l.max|int>1 %}<input name=level type=number min=0 max="{{l.max}}" value="{{l.b}}">{% endif %}
   <button class="b g">OK</button></form>{% else %}<small>У /sys/class/leds нічого не знайдено.</small>{% endfor %}</div></div>
  <div class="view pane" id=v-sys-upd hidden><h2>Оновлення панелі</h2><div class=card>
   <p>Версія панелі: <b>{{ver}}</b></p>
   <form method=post action=/update enctype=multipart/form-data><input type=hidden name=csrf value="{{csrf}}">
   <input type=file name=f accept=.py required><button class=b>Оновити панель</button></form>
   {% if bak %}<form method=post action=/rollback><input type=hidden name=csrf value="{{csrf}}"><button class="b r">Відкотити до попередньої</button></form>{% endif %}
   <small>Завантаж новий portal.py. Якщо за ~30 с панель не відповість, стара версія повернеться сама.</small></div>
   </div>
  <div class="view pane" id=v-sys-sys hidden><h2>Система</h2><div class=card><form method=post action=/reboot><input type=hidden name=csrf value="{{csrf}}"><button class="b r" onclick="return confirm('Перезавантажити?')">Перезавантажити</button></form></div></div>
 </div>
 <div class=stat><span id=cnt></span><span id=msg></span></div>
</div></div>
<input type=file id=fu multiple hidden>
<div class=cm id=cm></div>
<div class=ov id=ov><div class=ed role=dialog aria-modal=true>
 <div class=hb><button class=sv id=esv disabled>Зберегти</button><div class=ttl><b id=et></b><small id=es></small></div>
 <button class=ib id=ec aria-label=Закрити><svg viewBox="0 0 16 16"><path d="m4 4 8 8M12 4l-8 8"/></svg></button></div>
 <textarea id=ea spellcheck=false></textarea></div></div>
<div class=ov id=pv><div class=ed role=dialog aria-modal=true>
 <div class=hb><span style="width:34px"></span><div class=ttl><b id=pt></b><small id=ps></small></div>
 <button class=ib id=pc aria-label=Закрити><svg viewBox="0 0 16 16"><path d="m4 4 8 8M12 4l-8 8"/></svg></button></div>
 <div class=pvb id=pvb></div></div></div>
<div class=ov id=rs><div class=ed role=dialog aria-modal=true>
 <div class=hb><span style="width:34px"></span><div class=ttl><b>Результат</b></div><button class=ib id=rc aria-label=Закрити>✕</button></div>
 <pre id=rp></pre></div></div>
<div class=toast id=toast></div>
<script>const CFG={{boot|tojson}};</script>
<script>{{js|safe}}</script>
</body></html>"""


def done(view, msg=None):
    if msg:
        session['msg'] = msg
    return redirect('/#' + view)


@app.before_request
def guard():
    if request.endpoint == 'login':
        return
    if not session.get('ok'):
        if request.path.startswith('/api/'):
            return jsonify(error='Потрібен вхід'), 401
        if request.method == 'POST' or request.path != '/':
            return redirect('/')
        return
    if CFG.get('must_change') and request.endpoint not in ('index', 'account', 'logout', 'login'):
        if request.path.startswith('/api/'):
            return jsonify(error='Спочатку зміни логін і пароль'), 403
        return redirect('/')
    if request.method == 'POST':
        tok = session.get('csrf', '')
        got = request.headers.get('X-CSRF') or request.form.get('csrf', '')
        if not tok or not hmac.compare_digest(tok, got):
            abort(403)


@app.route('/login', methods=['POST'])
def login():
    ip = request.remote_addr
    ok_user = hmac.compare_digest(request.form.get('u', '').encode(), CFG.get('login', USER).encode())
    if check_pw(request.form.get('p', '')) and ok_user:
        session['ok'] = True
        session['csrf'] = secrets.token_hex(16)
        FAILS.pop(ip, None)
    else:
        FAILS[ip] = FAILS.get(ip, 0) + 1
        time.sleep(min(5, 0.5 * FAILS[ip]))  # затримка зростає з кожною помилкою
        session['msg'] = 'Невірний пароль'
    return redirect('/')


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')


@app.route('/')
def index():
    msg = session.pop('msg', None)
    if not session.get('ok'):
        return render_template_string(LOGIN, css=CSS, msg=msg)
    session.setdefault('csrf', secrets.token_hex(16))
    cf = sh('systemctl', 'is-active', 'cloudflared')[1] if shutil.which('cloudflared') else 'не встановлено'
    host = request.host.split(':')[0]
    boot = {'csrf': session['csrf'], 'home': HOME if HOME != '/' and os.path.isdir(HOME) else SITES, 'msg': msg,
            'full': bool(session.get('full')), 'must': bool(CFG.get('must_change'))}
    return render_template_string(PAGE, css=CSS, js=JS, boot=boot, csrf=session['csrf'], home=boot['home'],
                                  sites=load(), cf=cf, host=host, host_name=os.uname().nodename,
                                  user=USER, ver=VERSION, bak=os.path.exists(BAK),
                                  login=CFG.get('login', USER), leds=led_list(), roles=_lr['roles'], quiet=_lr['quiet'],
                                  sstate={n: site_state(v) for n, v in load().items()})


@app.route('/wifi', methods=['POST'])
def wifi():
    ssid = request.form.get('manual', '').strip() or request.form.get('ssid', '')
    if ssid:
        threading.Thread(target=do_connect, args=(ssid, request.form.get('pw', '')), daemon=True).start()
        session['msg'] = 'Підключаюсь до %s… Якщо за хвилину сторінка не відкрилась, перепідключи телефон.' % ssid
    return done('wifi')


@app.route('/upload', methods=['POST'])
def upload():
    name = request.form.get('name', '')
    entry = request.form.get('entry', '').strip()
    if not re.fullmatch(r'[a-z0-9-]{1,30}', name):
        return done('sites', 'Назва: тільки a-z, 0-9 і дефіс')
    if entry and not re.fullmatch(r'[A-Za-z0-9_.]+:[A-Za-z0-9_]+', entry):
        return done('sites', 'Некоректне значення «модуль:змінна»')
    try:
        err = deploy(name, request.files['zip'], entry)
        return done('sites', err or 'Сайт %s запущено' % name)
    except Exception as e:
        return done('sites', 'Помилка: %s' % e)


@app.route('/sitedel', methods=['POST'])
def sitedel():
    name = request.form.get('name', '')
    if re.fullmatch(r'[a-z0-9-]{1,30}', name):
        remove(name)
    return done('sites')


@app.route('/cf', methods=['POST'])
def cf():
    return done('cf', cf_install(request.form.get('t', '')))


@app.route('/cf/remove', methods=['POST'])
def cf_remove():
    sh('cloudflared', 'service', 'uninstall')
    return done('cf', 'Тунель видалено')


@app.route('/reboot', methods=['POST'])
def reboot():
    threading.Thread(target=lambda: (time.sleep(2), sh('systemctl', 'reboot')), daemon=True).start()
    return 'Перезавантаження…'


def restart_portal(check=True):
    # таймери systemd працюють поза процесом панелі, тому переживають її перезапуск
    if check:  # через 30 с перевіряємо, що панель відповідає, інакше повертаємо стару версію
        sh('systemd-run', '--on-active=30', '/bin/sh', '-c',
           'curl -fs -o /dev/null http://127.0.0.1/ || { cp %s %s && systemctl restart portal; }' % (BAK, SELF))
    sh('systemd-run', '--on-active=3', 'systemctl', 'restart', 'portal')


@app.route('/update', methods=['POST'])
def update():
    tmp = '/tmp/new_portal-%s.py' % secrets.token_hex(4)
    request.files['f'].save(tmp)
    rc, out = sh('python3', '-m', 'py_compile', tmp)
    ok = rc == 0 and 'app = Flask(' in open(tmp, errors='ignore').read()
    if not ok:
        os.remove(tmp)
        return done('sys-upd', 'Файл не підходить (помилка синтаксису або це не portal.py): ' + out[-200:])
    shutil.copy(SELF, BAK)
    shutil.copy(tmp, SELF)
    os.remove(tmp)
    restart_portal()
    return done('sys-upd', 'Оновлено. Панель перезапускається, онови сторінку через 10 секунд.')


@app.route('/rollback', methods=['POST'])
def rollback():
    if os.path.exists(BAK):
        shutil.copy(BAK, SELF)
        restart_portal(check=False)
        return done('sys-upd', 'Відкат виконано. Онови сторінку через 10 секунд.')
    return done('sys-upd')


# ---------- Стан системи ----------
CLK, PGSZ = os.sysconf('SC_CLK_TCK'), os.sysconf('SC_PAGE_SIZE')
_cpu = {'idle': 0, 'tot': 0, 'pct': 0.0}
_net = {'t': 0, 'v': {}}
_pr = {'t': 0, 'v': {}}
_du = {'t': 0, 'v': 0, 'run': False}


def rd(p):
    try:
        return open(p).read()
    except OSError:
        return ''


def refresh_du():
    out = sh('du', '-sxB1', SITES, t=20)[1].split()
    if out and out[0].isdigit():
        _du['v'] = int(out[0])
    _du['t'], _du['run'] = time.time(), False


@app.route('/api/stats')
def api_stats():
    import glob
    now = time.time()
    v = [int(x) for x in rd('/proc/stat').split('\n')[0].split()[1:] if x.isdigit()] or [0] * 5
    idle, tot = v[3] + (v[4] if len(v) > 4 else 0), sum(v)
    if _cpu['tot'] and tot - _cpu['tot'] > 20:
        _cpu['pct'] = round(max(0.0, 100 * (1 - (idle - _cpu['idle']) / (tot - _cpu['tot']))), 1)
    _cpu['idle'], _cpu['tot'] = idle, tot
    mi = {}
    for l in rd('/proc/meminfo').split('\n'):
        c = l.replace(':', ' ').split()
        if len(c) > 1 and c[1].isdigit():
            mi[c[0]] = int(c[1]) * 1024
    disks, seen = [], set()
    for l in sh('df', '-P', '-B1', '-x', 'tmpfs', '-x', 'devtmpfs', '-x', 'squashfs', '-x', 'overlay')[1].split('\n')[1:]:
        c = l.split()
        try:
            if len(c) >= 6 and c[0] not in seen:
                seen.add(c[0])
                disks.append({'mnt': c[5], 'total': int(c[1]), 'used': int(c[2])})
        except ValueError:
            pass
    temps = []
    for z in sorted(glob.glob('/sys/class/thermal/thermal_zone*')):
        t = rd(z + '/temp').strip()
        if t.lstrip('-').isdigit():
            temps.append({'n': rd(z + '/type').strip() or os.path.basename(z), 't': round(int(t) / 1000, 1)})
    net, dt = [], now - _net['t']
    for l in rd('/proc/net/dev').split('\n')[2:]:
        if ':' not in l:
            continue
        n, d = l.split(':', 1)
        n, c = n.strip(), d.split()
        if n == 'lo' or len(c) < 9:
            continue
        rx, tx, o = int(c[0]), int(c[8]), _net['v'].get(n)
        if rx + tx > 0:
            net.append({'n': n, 'rx': rx, 'tx': tx, 'rxs': max(0, (rx - o[0]) / dt) if o and dt > 0 else 0,
                        'txs': max(0, (tx - o[1]) / dt) if o and dt > 0 else 0})
        _net['v'][n] = (rx, tx)
    _net['t'] = now
    procs, pv, dtp = [], {}, now - _pr['t']
    for d in os.listdir('/proc'):
        st = rd('/proc/%s/stat' % d) if d.isdigit() else ''
        if not st:
            continue
        f = st[st.rindex(')') + 2:].split()
        ticks = int(f[11]) + int(f[12])
        pv[d] = ticks
        if d in _pr['v'] and dtp > 0:
            procs.append({'pid': int(d), 'n': st[st.index('(') + 1:st.rindex(')')],
                          'cpu': round(100 * (ticks - _pr['v'][d]) / (CLK * dtp), 1), 'mem': int(f[21]) * PGSZ})
    _pr['t'], _pr['v'] = now, pv
    procs.sort(key=lambda x: (-x['cpu'], -x['mem']))
    names = ['nginx', 'ttyd', 'wifi-watch'] + (['cloudflared'] if shutil.which('cloudflared') else []) 
    states = sh('systemctl', 'is-active', *names)[1].split('\n')
    svc = [{'n': n, 's': states[i] if i < len(states) else '?'} for i, n in enumerate(names)]
    svc += [{'n': 'сайт ' + n, 's': site_state(v)} for n, v in load().items()]
    if now - _du['t'] > 60 and not _du['run']:
        _du['run'] = True
        threading.Thread(target=refresh_du, daemon=True).start()
    return jsonify(cpu=_cpu['pct'], cores=os.cpu_count() or 1, load=list(os.getloadavg()),
                   uptime=float(rd('/proc/uptime').split()[0] or 0),
                   mem_total=mi.get('MemTotal', 0), mem_avail=mi.get('MemAvailable', 0),
                   swap_total=mi.get('SwapTotal', 0), swap_used=mi.get('SwapTotal', 0) - mi.get('SwapFree', 0),
                   disks=disks, temps=temps, net=net, procs=procs[:6], svc=svc, sites_bytes=_du['v'])


# ---------- 4G модем і лічильник трафіку ----------
import tarfile, tempfile, io, glob, datetime
from flask import send_file
TRAF = '/var/lib/portal/traffic.json'
_trl = threading.RLock()
_tr = {'last': {}, 'days': {}, 'boot': '', 'set': {'limit_gb': 0, 'start_day': 1, 'prefixes': 'wwan,rmnet,ppp'}, 'dirty': False}
_mm = {'t': 0, 'v': None, 'setup': ''}


def tr_load():
    try:
        d = json.load(open(TRAF))
        for k in ('last', 'days', 'boot'):
            _tr[k] = d.get(k, _tr[k])
        _tr['set'].update(d.get('set', {}))
    except Exception:
        pass
    with _trl:
        tr_sample()


def tr_save():
    try:
        os.makedirs(os.path.dirname(TRAF), exist_ok=True)
        json.dump({k: _tr[k] for k in ('last', 'days', 'boot', 'set')}, open(TRAF + '.tmp', 'w'))
        os.replace(TRAF + '.tmp', TRAF)
        _tr['dirty'] = False
    except OSError:
        pass


def tr_sample():
    boot = rd('/proc/sys/kernel/random/boot_id').strip()
    fresh = boot != _tr['boot']      # після перезавантаження лічильники ядра почалися з нуля
    if fresh:
        _tr['last'], _tr['boot'], _tr['dirty'] = {}, boot, True
    day = time.strftime('%Y-%m-%d')
    days = _tr['days'].setdefault(day, {})
    for l in rd('/proc/net/dev').split('\n')[2:]:
        if ':' not in l:
            continue
        n, c = l.split(':', 1)[0].strip(), l.split(':', 1)[1].split()
        if n == 'lo' or len(c) < 9:
            continue
        rx, tx, o = int(c[0]), int(c[8]), _tr['last'].get(n)
        if o is None:                 # перший раз бачимо інтерфейс: після перезавантаження рахуємо все, інакше лише точка відліку
            drx, dtx = (rx, tx) if fresh else (0, 0)
        elif rx >= o[0] and tx >= o[1]:
            drx, dtx = rx - o[0], tx - o[1]
        else:                         # лічильник скинувся (інтерфейс перезапустився)
            drx, dtx = rx, tx
        if drx or dtx:
            e = days.setdefault(n, [0, 0])
            e[0] += drx
            e[1] += dtx
            _tr['dirty'] = True
        _tr['last'][n] = [rx, tx]
    for k in [k for k in _tr['days'] if k < (datetime.date.today() - datetime.timedelta(days=400)).strftime('%Y-%m-%d')]:
        del _tr['days'][k]


def tr_loop():
    n = 0
    while True:
        time.sleep(60)
        try:
            with _trl:
                tr_sample()
                dw_sample()
                n += 1
                if _tr['dirty'] and n % 5 == 0:
                    tr_save()
                if _dw['dirty'] and n % 10 == 0:
                    dw_save()
        except Exception:
            pass


def period_start(sd):
    t = datetime.date.today()
    if t.day >= sd:
        return t.replace(day=sd)
    y, m = (t.year, t.month - 1) if t.month > 1 else (t.year - 1, 12)
    return datetime.date(y, m, sd)


@app.route('/api/traffic')
def api_traffic():
    with _trl:
        tr_sample()
        st = dict(_tr['set'])
        pf = tuple(x for x in st['prefixes'].split(',') if x)
        today, ps = time.strftime('%Y-%m-%d'), period_start(int(st['start_day'])).strftime('%Y-%m-%d')

        def tot(day, sim=True):
            r = [0, 0]
            for n, v in _tr['days'].get(day, {}).items():
                if n.startswith(pf) == sim:
                    r[0] += v[0]
                    r[1] += v[1]
            return r
        period = [0, 0]
        for day in _tr['days']:
            if day >= ps:
                t = tot(day)
                period = [period[0] + t[0], period[1] + t[1]]
        days = []
        for i in range(14):
            day = (datetime.date.today() - datetime.timedelta(days=i)).strftime('%Y-%m-%d')
            t = tot(day)
            days.append({'d': day, 'rx': t[0], 'tx': t[1]})
        other = {n: v for n, v in _tr['days'].get(today, {}).items() if not n.startswith(pf)}
        return jsonify(set=st, today=tot(today), period=period, period_start=ps, days=days, other=other)


@app.route('/api/traffic/settings', methods=['POST'])
def api_traffic_set():
    j = request.get_json(force=True, silent=True) or {}
    try:
        lim, sd = max(0.0, float(j.get('limit_gb', 0))), min(28, max(1, int(j.get('start_day', 1))))
    except (TypeError, ValueError):
        return jsonify(ok=False, err='Невірні значення')
    pf = re.sub(r'[^a-z0-9,_-]', '', str(j.get('prefixes', '')).lower()) or 'wwan,rmnet,ppp'
    with _trl:
        _tr['set'] = {'limit_gb': lim, 'start_day': sd, 'prefixes': pf}
        tr_save()
    return jsonify(ok=True)


def site_up(port):
    import socket
    try:
        with socket.create_connection(('127.0.0.1', int(port)), timeout=0.6):
            return True
    except OSError:
        return False


def site_state(v):
    return 'off' if v.get('off') else ('active' if site_up(v['port']) else 'inactive')


@app.route('/sitepower/<name>', methods=['POST'])
def sitepower(name):
    chk_site(name)
    d = load()
    v, on = d[name], request.form.get('on') == '1'
    if v['type'] == 'flask':
        sh('systemctl', 'enable' if on else 'disable', '--now', 'site-%s' % name)
    else:
        conf = '/etc/nginx/conf.d/site-%s.conf' % name
        if on and os.path.exists(conf + '.off'):
            os.rename(conf + '.off', conf)
        elif not on and os.path.exists(conf):
            os.rename(conf, conf + '.off')
        sh('systemctl', 'reload', 'nginx')
    v['off'] = not on
    save(d)
    err = report(name) if on and v['type'] == 'flask' else ''
    return done('sites', err or 'Сайт %s %s' % (name, 'увімкнено' if on else 'вимкнено'))


def radio_state():
    return sh('nmcli', 'radio', 'wwan')[1].strip()


def mm_json(*a):
    try:
        return json.loads(sh('mmcli', *a, '-J', t=10)[1])
    except Exception:
        return None


def fnum(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


@app.route('/api/modem')
def api_modem():
    if not shutil.which('mmcli'):
        return jsonify(ok=False, err='ModemManager не встановлено. Виконай по SSH: sudo apt install modemmanager', radio=radio_state())
    if _mm['v'] and time.time() - _mm['t'] < 4:
        return jsonify(_mm['v'])
    paths = (mm_json('-L') or {}).get('modem-list', [])
    if not paths:
        v = {'ok': False, 'err': 'Модем не знайдено. Перевір, чи вставлена SIM-картка, і чи працює служба ModemManager.'}
    else:
        idx = paths[0].rsplit('/', 1)[-1]
        if _mm['setup'] != idx:       # просимо ModemManager оновлювати рівні сигналу кожні 10 с
            sh('mmcli', '-m', idx, '--signal-setup=10')
            _mm['setup'] = idx
        m = (mm_json('-m', idx) or {}).get('modem', {})
        g, t = m.get('generic', {}), m.get('3gpp', {})
        sg = ((mm_json('-m', idx, '--signal-get') or {}).get('modem', {}).get('signal', {}))
        lte = sg.get('lte') or sg.get('5g') or sg.get('umts') or {}
        tech = g.get('access-technologies', [])
        v = {'ok': True, 'state': g.get('state'), 'operator': t.get('operator-name'), 'reg': t.get('registration-state'),
             'tech': tech if isinstance(tech, list) else [], 'model': ('%s %s' % (g.get('manufacturer', ''), g.get('model', ''))).strip(),
             'quality': int(fnum((g.get('signal-quality') or {}).get('value')) or 0),
             'rsrp': fnum(lte.get('rsrp')), 'rsrq': fnum(lte.get('rsrq')), 'snr': fnum(lte.get('snr') or lte.get('sinr'))}
    v['radio'] = radio_state()
    _mm['t'], _mm['v'] = time.time(), v
    return jsonify(v)


@app.route('/api/modem/power', methods=['POST'])
def api_modem_power():
    on = bool((request.get_json(force=True, silent=True) or {}).get('on'))
    rc, out = sh('nmcli', 'radio', 'wwan', 'on' if on else 'off')   # головний вимикач: NetworkManager пам'ятає його після перезавантаження
    paths = (mm_json('-L') or {}).get('modem-list', []) if shutil.which('mmcli') else []
    if paths:
        sh('mmcli', '-m', paths[0].rsplit('/', 1)[-1], '--enable' if on else '--disable')
    _mm['t'] = 0
    return jsonify(ok=rc == 0, err=out, radio=radio_state())


# ---------- Резервні копії ----------
SKIPD = {'venv', '.venv', '__pycache__', '.git'}
NMDIR = '/etc/NetworkManager/system-connections'
_job = {'run': False, 'log': []}


def site_entry(name):
    e = load().get(name, {}).get('entry')
    if e:
        return e
    m = re.search(r'-b 0\.0\.0\.0:\d+ (\S+)', rd('/etc/systemd/system/site-%s.service' % name))
    return m.group(1) if m else 'app:app'


@app.route('/api/backup')
def api_backup():
    parts, db = set(request.args.getlist('p')), load()
    fd, tmp = tempfile.mkstemp(suffix='.tar.gz', dir='/var/tmp')
    os.close(fd)
    man = {'app': 'openstick-portal', 'version': VERSION, 'created': time.strftime('%Y-%m-%d %H:%M:%S'), 'parts': sorted(parts),
           'sites': {n: {'type': v['type'], 'port': v['port'], 'entry': site_entry(n)} for n, v in db.items()} if 'sites' in parts else {}}
    skip = lambda ti: None if any(x in SKIPD for x in ti.name.split('/')) else ti
    with tarfile.open(tmp, 'w:gz') as tf:
        data = json.dumps(man, ensure_ascii=False, indent=1).encode()
        ti = tarfile.TarInfo('manifest.json')
        ti.size, ti.mtime = len(data), time.time()
        tf.addfile(ti, io.BytesIO(data))
        if 'sites' in parts:
            for n in db:
                tf.add('%s/%s' % (SITES, n), arcname='sites/' + n, filter=skip)
        if 'panel' in parts:
            for f in (LEDCFG, TRAF, LEDROLES):
                if os.path.exists(f):
                    tf.add(f, arcname='panel/' + os.path.basename(f))
        if 'wifi' in parts:
            for f in glob.glob(NMDIR + '/*.nmconnection'):
                tf.add(f, arcname='wifi/' + os.path.basename(f))
    fobj = open(tmp, 'rb')
    os.remove(tmp)        # файл живе, доки відповідь його читає, і зникає сам після завантаження
    return send_file(fobj, mimetype='application/gzip', as_attachment=True,
                     download_name='openstick-backup-%s.tar.gz' % time.strftime('%Y%m%d-%H%M'))


def activate_site(name, kind, port, entry):
    path = '%s/%s' % (SITES, name)
    if kind == 'flask':
        sh('python3', '-m', 'venv', path + '/venv', t=120)
        req = path + '/requirements.txt'
        rc, out = sh(path + '/venv/bin/pip', 'install', *(['-r', req] if os.path.exists(req) else []), 'gunicorn', t=900)
        if rc != 0:
            _job['log'].append('⚠️ %s: не вдалося встановити бібліотеки:\n%s' % (name, out[-300:]))
        sh('chown', '-R', USER, path)
        open('/etc/systemd/system/site-%s.service' % name, 'w').write(
            '[Unit]\nDescription=site %s\nAfter=network.target\n[Service]\nUser=%s\nWorkingDirectory=%s\n'
            'ExecStart=%s/venv/bin/gunicorn -w 1 -b 0.0.0.0:%d %s\nRestart=always\n[Install]\nWantedBy=multi-user.target\n'
            % (name, USER, path, path, port, entry or 'app:app'))
        sh('systemctl', 'daemon-reload')
        sh('systemctl', 'enable', '--now', 'site-%s' % name)
    else:
        open('/etc/nginx/conf.d/site-%s.conf' % name, 'w').write(
            'server { listen %d; root %s; index index.html;\n location / { try_files $uri $uri/ =404; } }\n' % (port, path))
        sh('systemctl', 'reload', 'nginx')
    d = load()
    d[name] = {'type': kind, 'port': port, 'entry': entry if kind == 'flask' else ''}
    save(d)


def restore_worker(path, parts):
    log = _job['log'].append
    try:
        with tarfile.open(path) as tf:
            mem = {}
            for m in tf.getmembers():
                n = os.path.normpath(m.name)
                if n.startswith('/') or n.startswith('..') or not (m.isreg() or m.isdir()):
                    raise ValueError('небезпечний вміст архіву: ' + m.name)
                mem[n] = m
            man = json.load(tf.extractfile(mem['manifest.json']))
            if man.get('app') != 'openstick-portal':
                raise ValueError('це не копія цієї панелі')

            def put(k, dst, mode=None):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with tf.extractfile(mem[k]) as a, open(dst, 'wb') as b:
                    shutil.copyfileobj(a, b)
                if mode:
                    os.chmod(dst, mode)
            if 'sites' in parts:
                for n, info in man.get('sites', {}).items():
                    if not re.fullmatch(r'[a-z0-9-]{1,30}', n):
                        continue
                    log('Сайт %s: відновлюю файли…' % n)
                    remove(n)
                    dst, pre = '%s/%s' % (SITES, n), 'sites/%s/' % n
                    os.makedirs(dst)
                    for k, m in mem.items():
                        if k.startswith(pre) and m.isreg():
                            put(k, os.path.join(dst, k[len(pre):]))
                    used, port = {v['port'] for v in load().values()}, int(info.get('port', 8001))
                    while port in used:
                        port += 1
                    sh('chown', '-R', USER, dst)
                    log('Сайт %s: запускаю (%s, порт %d)…' % (n, info.get('type'), port))
                    activate_site(n, info.get('type', 'static'), port, info.get('entry', 'app:app'))
            if 'panel' in parts:
                for k, dst in (('panel/leds.json', LEDCFG), ('panel/traffic.json', TRAF), ('panel/ledroles.json', LEDROLES)):
                    if k in mem:
                        put(k, dst)
                        log('Відновлено: ' + os.path.basename(dst))
                apply_saved_leds()
                roles_load()
                tr_load()
            if 'wifi' in parts:
                cnt = 0
                for k in mem:
                    if k.startswith('wifi/') and k.endswith('.nmconnection') and not os.path.basename(k).startswith('hotspot'):
                        put(k, NMDIR + '/' + os.path.basename(k), 0o600)
                        cnt += 1
                sh('nmcli', 'connection', 'reload')
                log('Wi-Fi мереж відновлено: %d' % cnt)
        log('✅ Готово')
    except Exception as e:
        log('❌ Помилка: %s' % e)
    finally:
        _job['run'] = False
        if os.path.exists(path):
            os.remove(path)


@app.route('/api/restore', methods=['POST'])
def api_restore():
    if _job['run']:
        return jsonify(ok=False, err='Відновлення вже триває')
    f = request.files.get('f')
    if not f:
        return jsonify(ok=False, err='Вибери файл копії')
    fd, tmp = tempfile.mkstemp(suffix='.tar.gz', dir='/var/tmp')
    os.close(fd)
    f.save(tmp)
    _job['run'], _job['log'] = True, ['Починаю відновлення…']
    threading.Thread(target=restore_worker, args=(tmp, set(request.form.getlist('p'))), daemon=True).start()
    return jsonify(ok=True)


@app.route('/api/restore/status')
def api_restore_status():
    return jsonify(run=_job['run'], log=_job['log'][-30:])


# ---------- Ролі світлодіодів і нічний режим ----------
LEDROLES = '/etc/portal/ledroles.json'
ROLES = ('cpu', 'wifi', 'lte', 'traffic', 'sites', 'temp')
_lr = {'roles': {}, 'quiet': {'on': False, 'from': '23:00', 'to': '07:00'}}
_lx = {'cpu': (0, 0), 't': {}, 'net': (0, 0, 0)}
_lp = {}


def roles_load():
    try:
        d = json.load(open(LEDROLES))
        _lr['roles'] = {k: v for k, v in d.get('roles', {}).items() if v in ROLES}
        _lr['quiet'].update(d.get('quiet', {}))
    except Exception:
        pass


def roles_save():
    try:
        os.makedirs(os.path.dirname(LEDROLES), exist_ok=True)
        json.dump(_lr, open(LEDROLES, 'w'))
    except OSError:
        pass


def role_set(n, role, restore=True):
    _lp.pop(n, None)
    if role:
        _lr['roles'][n] = role
    else:
        _lr['roles'].pop(n, None)
        if restore:      # повертаємо збережений ручний стан
            try:
                a = json.load(open(LEDCFG)).get(n)
                led_set(n, *(a or ['off']))
            except Exception:
                pass
    roles_save()


def cached(key, ttl, fn):
    t, v = _lx['t'].get(key, (0, None))
    if time.time() - t > ttl:
        v = fn()
        _lx['t'][key] = (time.time(), v)
    return v


def cpu_now():
    v = [int(x) for x in rd('/proc/stat').split('\n')[0].split()[1:] if x.isdigit()] or [0] * 5
    idle, tot = v[3] + (v[4] if len(v) > 4 else 0), sum(v)
    pi, pt = _lx['cpu']
    _lx['cpu'] = (idle, tot)
    return max(0.0, 100 * (1 - (idle - pi) / (tot - pt))) if tot - pt > 20 else 0.0


def net_rate():
    tot, now = 0, time.time()
    for l in rd('/proc/net/dev').split('\n')[2:]:
        if ':' in l:
            n, d = l.split(':', 1)
            c = d.split()
            if n.strip() != 'lo' and len(c) >= 9:
                tot += int(c[0]) + int(c[8])
    p = _lx['net']
    _lx['net'] = (tot, now, 0)
    return max(0, tot - p[0]) / max(0.5, now - p[1]) if p[1] else 0


def wifi_now():
    out = sh('nmcli', '-t', '-f', 'NAME,TYPE', 'connection', 'show', '--active')[1].split('\n')
    wl = [l.split(':')[0] for l in out if '802-11-wireless' in l or ':wifi' in l]
    return 'ap' if 'hotspot' in wl else ('client' if wl else 'down')


def lte_now():
    if radio_state() == 'disabled':
        return 'off'
    paths = (mm_json('-L') or {}).get('modem-list', []) if shutil.which('mmcli') else []
    if not paths:
        return 'off'
    st = (mm_json('-m', paths[0].rsplit('/', 1)[-1]) or {}).get('modem', {}).get('generic', {}).get('state')
    return 'connected' if st == 'connected' else ('search' if st in ('registered', 'searching', 'connecting', 'enabled', 'enabling') else 'off')


def sites_now():
    live = [v for v in load().values() if not v.get('off')]
    return 'none' if not live else ('ok' if all(site_up(v['port']) for v in live) else 'bad')


def temp_now():
    import glob
    t = [int(x) / 1000 for x in (rd(z + '/temp').strip() for z in glob.glob('/sys/class/thermal/thermal_zone*')) if x.lstrip('-').isdigit()]
    return max(t) if t else 0


def role_pattern(role, c):
    q = lambda ms: max(50, min(1000, int(round(ms / 50.0)) * 50))
    if role == 'cpu':
        h = q(700 - 8 * c['cpu'])
        return ['blink', h, h]
    if role == 'wifi':
        return {'client': ['on'], 'ap': ['blink', 900, 900]}.get(c['wifi'], ['blink', 150, 150])
    if role == 'lte':
        return {'connected': ['on'], 'search': ['blink', 900, 900]}.get(c['lte'], ['off'])
    if role == 'traffic':
        r = c['rate']
        if r < 500:
            return ['off']
        h = 500 if r < 5120 else 200 if r < 51200 else 100 if r < 512000 else 50
        return ['blink', h, h]
    if role == 'sites':
        return {'ok': ['on'], 'bad': ['blink', 150, 150]}.get(c['sites'], ['off'])
    t = c['temp']
    return ['off'] if t < 60 else (['blink', 700, 700] if t < 70 else ['blink', 100, 100])


def in_quiet(q):
    if not q.get('on'):
        return False
    now, a, b = time.strftime('%H:%M'), q.get('from', '23:00'), q.get('to', '07:00')
    return (a <= now < b) if a <= b else (now >= a or now < b)


def led_tick():
    leds = [l['name'] for l in led_list()]
    quiet = in_quiet(_lr['quiet'])
    if not leds or (not _lr['roles'] and not quiet and 'q' not in _lp.values()):
        return
    used, ctx = set(_lr['roles'].values()), {}
    if 'cpu' in used:
        ctx['cpu'] = cpu_now()
    if 'traffic' in used:
        ctx['rate'] = net_rate()
    for role, key, ttl, fn in (('wifi', 'wifi', 4, wifi_now), ('lte', 'lte', 10, lte_now), ('sites', 'sites', 6, sites_now), ('temp', 'temp', 10, temp_now)):
        if role in used:
            ctx[key] = cached(key, ttl, fn)
    for n in leds:
        role = _lr['roles'].get(n)
        if quiet:
            want, mark = ['off'], 'q'
        elif role:
            want = role_pattern(role, ctx)
            mark = tuple(want)
        else:
            if _lp.get(n) == 'q':     # нічний режим закінчився: повертаємо ручний стан
                try:
                    a = json.load(open(LEDCFG)).get(n)
                except Exception:
                    a = None
                led_set(n, *(a or ['off']))
            _lp.pop(n, None)
            continue
        if _lp.get(n) != mark:
            led_set(n, *want)
            _lp[n] = mark


def led_loop():
    while True:
        time.sleep(2)
        try:
            led_tick()
        except Exception:
            pass


@app.route('/settings/ledrole', methods=['POST'])
def ledrole():
    f = request.form
    names = [l['name'] for l in led_list()]
    if f.get('preset') == 'std':
        for l in led_list():
            c = next((k for k in ('red', 'green', 'blue') if k in l['name'].lower()), None)
            if c:
                role_set(l['name'], {'red': 'cpu', 'green': 'wifi', 'blue': 'lte'}[c])
        session['msg'] = 'Стандартну індикацію застосовано (за кольором у назві світлодіода).'
    else:
        n, role = f.get('n', ''), f.get('role', 'manual')
        if n not in names or (role != 'manual' and role not in ROLES):
            abort(400)
        role_set(n, None if role == 'manual' else role)
        session['msg'] = 'Збережено: %s' % n
    return done('sys-led')


@app.route('/settings/ledquiet', methods=['POST'])
def ledquiet():
    f, ok = request.form, re.compile(r'^\d\d:\d\d$')
    a, b = f.get('from', ''), f.get('to', '')
    if not (ok.match(a) and ok.match(b)):
        session['msg'] = 'Невірний час'
    else:
        _lr['quiet'] = {'on': bool(f.get('on')), 'from': a, 'to': b}
        roles_save()
        session['msg'] = 'Нічний режим %s' % ('увімкнено' if f.get('on') else 'вимкнено')
    return done('sys-led')


# ---------- Запис на флешку ----------
DISKIO = '/var/lib/portal/diskio.json'
JCONF, JDIR, NGX, FSTAB = '/etc/systemd/journald.conf.d/99-portal.conf', '/var/log/journal', '/etc/nginx/nginx.conf', '/etc/fstab'
_dw = {'last': 0, 'boot': '', 'days': {}, 'dirty': False}
_pw = {'t': 0, 'v': {}, 'tot': 0}


def dw_total():
    t = 0
    for l in rd('/proc/diskstats').split('\n'):
        c = l.split()
        if len(c) > 9 and re.fullmatch(r'mmcblk\d+|sd[a-z]+|nvme\d+n\d+|vd[a-z]+', c[2]):
            t += int(c[9]) * 512
    return t


def dw_sample():
    boot, cur = rd('/proc/sys/kernel/random/boot_id').strip(), dw_total()
    delta = cur if boot != _dw['boot'] else (cur - _dw['last'] if cur >= _dw['last'] else cur)
    _dw['boot'], _dw['last'] = boot, cur
    if delta > 0:
        day = time.strftime('%Y-%m-%d')
        _dw['days'][day] = _dw['days'].get(day, 0) + delta
        _dw['dirty'] = True
    old = (datetime.date.today() - datetime.timedelta(days=400)).strftime('%Y-%m-%d')
    for k in [k for k in _dw['days'] if k < old]:
        del _dw['days'][k]


def dw_save():
    try:
        os.makedirs(os.path.dirname(DISKIO), exist_ok=True)
        json.dump({k: _dw[k] for k in ('last', 'boot', 'days')}, open(DISKIO + '.tmp', 'w'))
        os.replace(DISKIO + '.tmp', DISKIO)
        _dw['dirty'] = False
    except OSError:
        pass


def dw_load():
    try:
        d = json.load(open(DISKIO))
        _dw.update({k: d[k] for k in ('last', 'boot', 'days') if k in d})
    except Exception:
        pass
    dw_sample()


def emmc_life(root='/sys'):
    import glob
    for pat in ('/block/mmcblk*/device/life_time', '/class/mmc_host/mmc*/mmc*/life_time'):
        for f in glob.glob(root + pat):
            try:
                v = [int(x, 16) for x in rd(f).split()]
            except ValueError:
                continue
            eol = rd(os.path.join(os.path.dirname(f), 'pre_eol_info')).strip()
            if not any(v) and eol in ('', '0x00'):
                continue          # 0x00 = «не визначено»: чип знос не повідомляє
            rng = lambda x: 'перевищено' if x > 10 else ('%d–%d%%' % ((x - 1) * 10, x * 10) if x else '—')
            return ' / '.join(rng(x) for x in v), {'0x01': 'норма', '0x02': 'попередження (80%)', '0x03': 'критично (90%)'}.get(eol, eol or '—')
    return None


def du_size(path):
    out = sh('du', '-sxB1', path, t=6)[1].split()
    return int(out[0]) if out and out[0].isdigit() else 0


@app.route('/api/wear')
def api_wear():
    now, cur = time.time(), dw_total()
    with _trl:
        dw_sample()
        days = dict(_dw['days'])
    procs, pv, dt = [], {}, now - _pw['t']
    for d in os.listdir('/proc'):
        m = re.search(r'write_bytes:\s*(\d+)', rd('/proc/%s/io' % d)) if d.isdigit() else None
        if not m:
            continue
        w, o = int(m.group(1)), _pw['v'].get(d)
        pv[d] = w
        procs.append({'pid': int(d), 'n': rd('/proc/%s/comm' % d).strip(), 'cmd': rd('/proc/%s/cmdline' % d).replace('\0', ' ')[:70],
                      'total': w, 'rate': max(0, (w - o) / dt) if o is not None and dt > 0 else 0})
    rate = max(0, cur - _pw['tot']) / dt if _pw['t'] and dt > 0 else 0
    _pw['t'], _pw['v'], _pw['tot'] = now, pv, cur
    procs = [x for x in procs if x['total'] >= 4096 or x['rate'] > 0]
    procs.sort(key=lambda x: (-x['rate'], -x['total']))
    series = [days.get((datetime.date.today() - datetime.timedelta(days=i)).strftime('%Y-%m-%d'), 0) for i in range(7)]
    hist = [v for k, v in sorted(days.items())[-30:]]
    life = emmc_life()
    opts = sh('findmnt', '-no', 'OPTIONS', '/')[1].strip().split(',')
    fs_ok = any(len(l.split()) >= 4 and l.split()[1] == '/' for l in rd(FSTAB).split('\n') if not l.strip().startswith('#'))
    sizes = cached('wsz', 60, lambda: {'journal': du_size(JDIR), 'varlog': du_size('/var/log')})
    return jsonify(life=life[0] if life else None, eol=life[1] if life else None, boot=cur, today=days.get(time.strftime('%Y-%m-%d'), 0),
                   week=series, avg=(sum(hist) / len(hist) if hist else 0), ndays=len(hist), rate=rate, procs=procs[:8], sizes=sizes,
                   acts={'journal': os.path.exists(JCONF), 'nginx': bool(re.search(r'(?m)^\s*access_log\s+off\s*;', rd(NGX))),
                         'noatime': 'noatime' in opts, 'noatime_ok': fs_ok})


def wear_journal(on):
    if on:
        os.makedirs(os.path.dirname(JCONF), exist_ok=True)
        open(JCONF, 'w').write('[Journal]\nStorage=volatile\nRuntimeMaxUse=16M\nRuntimeKeepFree=8M\n')
        sh('systemctl', 'restart', 'systemd-journald')
        shutil.rmtree(JDIR, ignore_errors=True)
        return 'Журнали systemd тепер лише в пам’яті (до 16 МБ), на флешку не пишуться'
    if os.path.exists(JCONF):
        os.remove(JCONF)
    os.makedirs(JDIR, exist_ok=True)
    sh('systemd-tmpfiles', '--create', '--prefix', JDIR)
    sh('systemctl', 'restart', 'systemd-journald')
    return 'Журнали знову зберігаються на флешці'


def wear_nginx(on):
    bak = NGX + '.portal-bak'
    if on:
        src = rd(NGX)
        if not src:
            raise ValueError('Не знайшов ' + NGX)
        if not os.path.exists(bak):
            shutil.copy(NGX, bak)
        new = re.sub(r'(?m)^(\s*)access_log\s+[^;]+;', r'\1access_log off;', src)
        new = re.sub(r'(?m)^(\s*)error_log\s+(\S+)(\s+\w+)?\s*;', r'\1error_log \2 crit;', new)
        open(NGX, 'w').write(new)
        rc, out = sh('nginx', '-t')
        if rc != 0:
            shutil.copy(bak, NGX)
            raise ValueError('nginx відхилив конфіг, зміни скасовано: ' + out[-200:])
        sh('systemctl', 'reload', 'nginx')
        return 'Журнал доступу nginx вимкнено, у журнал помилок пишуться лише критичні'
    if os.path.exists(bak):
        shutil.copy(bak, NGX)
        sh('systemctl', 'reload', 'nginx')
    return 'Налаштування nginx повернено'


NOATIME_UNIT = '/etc/systemd/system/portal-noatime.service'


def wear_noatime(on):
    if on:
        open(NOATIME_UNIT, 'w').write(
            '[Unit]\nDescription=Remount / with noatime (OpenStick portal)\nAfter=local-fs.target\n[Service]\nType=oneshot\n'
            'RemainAfterExit=yes\nExecStart=/bin/mount -o remount,noatime /\nExecStop=/bin/mount -o remount,relatime /\n'
            '[Install]\nWantedBy=multi-user.target\n')
        sh('systemctl', 'daemon-reload')
        rc, out = sh('systemctl', 'enable', '--now', 'portal-noatime.service')
        if rc != 0:
            os.remove(NOATIME_UNIT)
            sh('systemctl', 'daemon-reload')
            raise ValueError('Не вдалося увімкнути, зміни скасовано: ' + out[-200:])
        return 'noatime увімкнено: читання файлів більше не оновлює час доступу (діє й після перезавантаження)'
    sh('systemctl', 'disable', '--now', 'portal-noatime.service')
    if os.path.exists(NOATIME_UNIT):
        os.remove(NOATIME_UNIT)
        sh('systemctl', 'daemon-reload')
    sh('mount', '-o', 'remount,relatime', '/')
    return 'noatime вимкнено: повернено стандартну поведінку'


@app.route('/api/wear/<act>', methods=['POST'])
def api_wear_act(act):
    on = bool((request.get_json(force=True, silent=True) or {}).get('on'))
    fn = {'journal': wear_journal, 'nginx': wear_nginx, 'noatime': wear_noatime}.get(act)
    if not fn:
        abort(404)
    try:
        return jsonify(ok=True, msg=fn(on))
    except (ValueError, OSError) as e:
        return jsonify(ok=False, err=str(e))


def chk_site(site):
    if not re.fullmatch(r'[a-z0-9-]{1,30}', site) or site not in load():
        abort(404)
    return '%s/%s' % (SITES, site)


@app.route('/api/full', methods=['POST'])
def api_full():
    session['full'] = True
    return jsonify(ok=True)


@app.route('/settings/account', methods=['POST'])
def account():
    f = request.form
    login, pw = f.get('login', '').strip(), f.get('pw', '')
    if not check_pw(f.get('cur', '')):
        msg = 'Поточний пароль невірний'
    elif not re.fullmatch(r'[A-Za-z0-9_.-]{2,32}', login):
        msg = 'Логін: 2–32 символи, латиниця, цифри, _ . -'
    elif len(pw) < 6 or pw != f.get('pw2'):
        msg = 'Пароль від 6 символів, і обидва поля мають збігатися'
    elif any(c in pw for c in '"\\\r\n'):
        msg = 'У паролі не можна використовувати " \\ і переноси рядка'
    else:
        set_creds(login, pw)
        msg = 'Логін і пароль змінено.'
        if f.get('linux'):
            try:
                subprocess.run(['chpasswd'], input='%s:%s' % (USER, pw), text=True, check=True, timeout=20)
                msg += ' Пароль Linux-користувача %s теж змінено.' % USER
            except Exception as e:
                msg += ' Пароль Linux не змінено: %s' % e
    session['msg'] = msg
    return done('sys-acc')


@app.route('/settings/led', methods=['POST'])
def led():
    n = request.form.get('n', '')
    cur = [l for l in led_list() if l['name'] == n]
    if not cur:
        abort(404)

    def num(k, dflt):
        try:
            return max(0, int(request.form.get(k)))
        except (TypeError, ValueError):
            return dflt
    mode = request.form.get('mode', 'off')
    if mode not in ('off', 'on', 'blink', 'level') and mode not in cur[0]['trigs']:
        abort(400)
    args = [mode, num('on', 500), num('off', 500), num('level', 1)]
    role_set(n, None, False)
    errs = led_set(n, *args)
    try:
        d = json.load(open(LEDCFG))
    except Exception:
        d = {}
    d[n] = args
    json.dump(d, open(LEDCFG, 'w'))
    now = [l for l in led_list() if l['name'] == n][0]
    session['msg'] = 'Світлодіод %s: %s\nЗараз: trigger=%s, яскравість=%s' % (n, mode, now['trig'], now['b']) + \
                     ('\nПомилки:\n' + '\n'.join(errs[:4]) if errs else '')
    return done('sys-led')


@app.route('/settings/ledpreset', methods=['POST'])
def ledpreset():
    on = LEDCOMBO.get(request.form.get('combo'))
    if on is None:
        abort(400)
    blink = request.form.get('m') == 'blink'
    errs, used = [], []
    for l in led_list():
        c = next((k for k in ('red', 'green', 'blue') if k in l['name'].lower()), None)
        if not c:
            continue
        mode = ('blink' if blink else 'on') if c in on else 'off'
        role_set(l['name'], None, False)
        errs += led_set(l['name'], mode)
        led_save(l['name'], [mode, 500, 500, 1])
        used.append(l['name'])
    if not used:
        session['msg'] = 'У назвах світлодіодів немає red/green/blue, скористайся ручним керуванням нижче.'
    else:
        session['msg'] = 'Застосовано до: %s' % ', '.join(used) + ('\nПомилки:\n' + '\n'.join(errs[:4]) if errs else '')
    return done('sys-led')


@app.route('/pip/<site>', methods=['POST'])
def pip(site):
    base = chk_site(site)
    if load()[site]['type'] != 'flask':
        abort(400)
    v, req = base + '/venv', base + '/requirements.txt'
    act = request.form.get('act')
    pk = [x for x in re.findall(r'[A-Za-z0-9_.\[\]<>=!~,-]+', request.form.get('pk', '')) if not x.startswith('-')]
    if act == 'rebuild' or not os.path.exists(v + '/bin/pip'):
        shutil.rmtree(v, ignore_errors=True)
        sh('python3', '-m', 'venv', v, t=120)
        out = sh(v + '/bin/pip', 'install', 'gunicorn', *(['-r', req] if os.path.exists(req) else []), t=900)[1]
    elif act == 'install' and pk:
        out = sh(v + '/bin/pip', 'install', '-U', *pk, t=900)[1]
    elif act == 'uninstall' and pk:
        out = sh(v + '/bin/pip', 'uninstall', '-y', *pk)[1]
    elif act == 'req' and os.path.exists(req):
        out = sh(v + '/bin/pip', 'install', '-r', req, t=900)[1]
    elif act == 'freeze':
        session['msg'] = sh(v + '/bin/pip', 'freeze')[1] or 'Порожньо'
        return done('sites')
    else:
        session['msg'] = 'Вкажи назви пакетів (або додай requirements.txt)'
        return done('sites')
    sh('chown', '-R', USER, base)
    sh('systemctl', 'restart', 'site-' + site)
    r = report(site)
    session['msg'] = (r + '\n\n' if r else 'Готово, сайт перезапущено.\n') + out[-500:]
    return done('sites')


@app.route('/restart/<site>', methods=['POST'])
def restart_site(site):
    chk_site(site)
    if load()[site]['type'] == 'flask':
        sh('systemctl', 'restart', 'site-' + site)
        session['msg'] = report(site) or 'Сайт перезапущено'
    return done('sites')


@app.route('/log/<site>')
def site_logs(site):
    chk_site(site)
    st = sh('systemctl', 'is-active', 'site-' + site)[1]
    lg = site_log(site, 40)
    session['msg'] = 'Стан: %s\n%s\n%s' % (st, hint(lg), lg[-1500:])
    return done('sites')


apply_saved_leds()
roles_load()
tr_load()
dw_load()
if __name__ != '__main__':
    threading.Thread(target=tr_loop, daemon=True).start()
    threading.Thread(target=led_loop, daemon=True).start()

if __name__ == '__main__':
    import sys
    if sys.argv[1:] == ['reset']:
        CFG['secret'] = secrets.token_hex(32)  # розлогінює всі старі сесії
        set_creds('admin', 'admin', must=True)
        sh('systemctl', 'restart', 'portal')
        print('Готово: логін admin, пароль admin. Панель попросить змінити їх одразу після входу.')
