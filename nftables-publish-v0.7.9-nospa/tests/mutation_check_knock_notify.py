#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""端口敲门成功邮件通知的变异验证。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/mutation_check_knock_notify.py
"""
import atexit
import hashlib
import os
import py_compile
import signal
import subprocess
import sys
import tempfile

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {
    'kn': os.path.join(ROOT, 'backend', 'knock_notify.py'),
    'app': os.path.join(ROOT, 'backend', 'app.py'),
}
TEST = os.path.join(ROOT, 'tests', 'test_knock_notify.py')

ORIG = {k: open(v, encoding='utf-8').read() for k, v in FILES.items()}
ORIG_SHA = {k: hashlib.sha256(s.encode('utf-8')).hexdigest()
            for k, s in ORIG.items()}

MUTATIONS = [
    ('KN-1 授权码文件权限放宽为 0644（其他本地用户可读）', 'kn',
     [('        os.chmod(path, 0o600)',
       '        os.chmod(path, 0o644)')]),

    ('KN-2 脱敏视图泄露授权码明文', 'kn',
     [("        'password_set': has_smtp_password(secret_path=secret_path),",
       "        'password_set': has_smtp_password(secret_path=secret_path),\n"
       "        'smtp_password': read_smtp_password(secret_path=secret_path),")]),

    ('KN-3 启用通知时允许缺少授权码', 'kn',
     [("        if not password_available:\n"
       "            raise KnockNotifyError('启用邮件通知时必须先设置 SMTP 授权码')",
       "        pass")]),

    ('KN-4 邮件头放行 CR/LF 注入', 'kn',
     [("    if '\\r' in s or '\\n' in s:\n"
       "        raise KnockNotifyError('邮件头不允许包含换行符')",
       "    pass")]),

    ('KN-5 邮箱格式校验失效', 'kn',
     [("        if _has_control_chars(user) or not _EMAIL_RE.match(user):",
       "        if False:")]),

    ('KN-6 日志解析把步骤 3 也误当敲门成功', 'kn',
     [("    r'\\[(WAN|LAN)-KNOCK4-SUCCEED\\].*?\\bSRC=([0-9A-Fa-f:.]+)'",
       "    r'\\[(?:(WAN|LAN)-)?KNOCK4-(?:SUCCEED|OK-S3)\\].*?\\bSRC=([0-9A-Fa-f:.]+)'"),
      ("    if not line or 'KNOCK4-SUCCEED' not in line:",
       "    if not line:")]),

    ('KN-7 wan_only=True 时仍然对 LAN 敲门发信', 'kn',
     [("        if settings.get('wan_only', True) and event.get('scope') != 'WAN':\n"
       "            return False",
       "        pass")]),

    ('KN-8 同 IP 冷却去重失效（会被刷爆邮箱）', 'kn',
     [("            if prev is not None and cooldown > 0 and (ts - prev) < cooldown:\n"
       "                return False",
       "            pass")]),

    ('KN-9 SMTP 发信跳过 login 认证', 'kn',
     [("        else:\n"
       "            with smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT) as server:\n"
       "                server.ehlo()\n"
       "                server.login(user, pwd)\n"
       "                server.send_message(msg)",
       "        else:\n"
       "            with smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT) as server:\n"
       "                server.ehlo()\n"
       "                server.send_message(msg)")]),

    ('KN-10 授权码写进 config.json', 'app',
     [("        cfg['knock_notify'] = clean",
       "        cfg['knock_notify'] = dict(clean, smtp_password=body.get('smtp_password', ''))")]),

    ('KN-11 /api/knock-notify/config 校验失败误返 200', 'app',
     [("    except knock_notify.KnockNotifyError as e:\n"
       "        return jsonify({\n"
       "            'success': False,\n"
       "            'code': 'KNOCK_NOTIFY_INVALID',\n"
       "            'message': str(e),\n"
       "        }), 400",
       "    except knock_notify.KnockNotifyError as e:\n"
       "        return jsonify({'success': True, 'data': {}}), 200")]),

    ('KN-12 忽略授权码中的控制字符', 'kn',
     [("    if _has_control_chars(pwd):\n"
       "        raise KnockNotifyError('授权码包含非法控制字符')",
       "    pass")]),
]


def restore():
    for k, path in FILES.items():
        with open(path, 'w', encoding='utf-8') as f:
            f.write(ORIG[k])


atexit.register(restore)
for _sig in (signal.SIGINT, signal.SIGTERM):
    signal.signal(_sig, lambda s, f: (restore(), sys.exit(128 + s)))


def run_test():
    r = subprocess.run([sys.executable, TEST], capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout or '') + (r.stderr or '')


def main():
    print('=== 基准运行（未变异源码） ===')
    rc, out = run_test()
    if rc != 0:
        print('  [FAIL] 基准测试未通过:\n' + out)
        return 1
    print('  [PASS] 基准测试通过')

    caught = 0
    missed = []
    for name, fkey, pairs in MUTATIONS:
        src = ORIG[fkey]
        mut = src
        anchor_ok = True
        for old, new in pairs:
            if old not in mut:
                print(f'  [FAIL] 锚点未命中: {name}')
                anchor_ok = False
                break
            mut = mut.replace(old, new, 1)
        if not anchor_ok:
            missed.append((name, '锚点未命中'))
            continue

        with tempfile.NamedTemporaryFile('w', suffix='.py', delete=False, encoding='utf-8') as tf:
            tf.write(mut)
            tmp_path = tf.name
        try:
            py_compile.compile(tmp_path, doraise=True)
        except py_compile.PyCompileError as e:
            print(f'  [FAIL] 变异产生语法错误: {name} — {e}')
            missed.append((name, '语法错误'))
            continue
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        try:
            with open(FILES[fkey], 'w', encoding='utf-8') as f:
                f.write(mut)
            rc, _ = run_test()
        finally:
            restore()

        if rc != 0:
            caught += 1
            print(f'  [PASS] 已捕获: {name}')
        else:
            print(f'  [FAIL] 漏网: {name}')
            missed.append((name, '漏网'))

    for k, path in FILES.items():
        cur_sha = hashlib.sha256(open(path, encoding='utf-8').read().encode('utf-8')).hexdigest()
        if cur_sha != ORIG_SHA[k]:
            print(f'  [FAIL] 源码未还原干净: {path}')
            return 1

    print(f'\n变异捕获: {caught} / {len(MUTATIONS)}')
    if missed:
        for n, reason in missed:
            print(f'  漏网/失败: {n} ({reason})')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
