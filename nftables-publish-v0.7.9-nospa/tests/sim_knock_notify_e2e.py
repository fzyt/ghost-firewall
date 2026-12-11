#!/usr/bin/env python3
"""模拟测试：假 logread + 假 SMTP，端到端验证敲门成功邮件的后台监听线程。

不碰真机、不碰外网。流程：
  假 logread（逐行吐日志）-> KnockNotifier 监听线程 -> 异步队列 -> smtplib -> 本地假 SMTP
"""
import os, socket, stat, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'backend'))

SB = tempfile.mkdtemp(prefix='knock-sim-')
SECRET = os.path.join(SB, 'smtp-secret')
BIN = os.path.join(SB, 'bin')
os.makedirs(BIN)

# 假 logread：先吐噪声与各类敲门日志，再挂住（模拟 -f 持续监听）
with open(os.path.join(BIN, 'logread'), 'w') as f:
    f.write('''#!/bin/sh
echo "kern.info kernel: [KNOCK4-OK-S3] SRC=9.9.9.9 DST=1.1.1.1"
echo "kern.info kernel: [LAN-KNOCK4-SUCCEED] IN=br-lan SRC=192.168.100.50 DST=192.168.100.193"
echo "kern.info kernel: [WAN-KNOCK4-SUCCEED] IN=eth0 SRC=183.141.10.20 DST=192.168.100.193"
echo "kern.info kernel: [WAN-KNOCK4-SUCCEED] IN=eth0 SRC=183.141.10.20 DST=192.168.100.193"
echo "kern.info kernel: [WAN-KNOCK4-SUCCEED] IN=eth0 SRC=240e:3b4:1::1 DST=240e::2"
sleep 30
''')
os.chmod(os.path.join(BIN, 'logread'), 0o755)
os.environ['PATH'] = BIN + os.pathsep + os.environ['PATH']

import knock_notify
knock_notify.SMTP_SECRET_PATH = SECRET
knock_notify.write_smtp_password('sim-auth-code-1234')

mails = []
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 0)); srv.listen(5); port = srv.getsockname()[1]

def serve():
    srv.settimeout(1)
    end = time.time() + 12
    while time.time() < end:
        try:
            c, _ = srv.accept()
        except OSError:
            continue
        c.settimeout(5)
        c.sendall(b'220 sim\r\n'); buf = b''; indata = False; body = b''
        try:
            while True:
                d = c.recv(4096)
                if not d: break
                buf += d
                if indata:
                    if b'\r\n.\r\n' in buf:
                        body = buf.split(b'\r\n.\r\n')[0]; c.sendall(b'250 OK\r\n'); indata = False; buf = b''
                    continue
                while b'\r\n' in buf:
                    line, buf = buf.split(b'\r\n', 1); u = line.upper()
                    if u.startswith(b'EHLO'): c.sendall(b'250-sim\r\n250 AUTH PLAIN LOGIN\r\n')
                    elif u.startswith(b'AUTH'): c.sendall(b'235 ok\r\n')
                    elif u == b'DATA': indata = True; c.sendall(b'354 go\r\n'); break
                    elif u == b'QUIT': c.sendall(b'221 bye\r\n'); raise StopIteration
                    else: c.sendall(b'250 OK\r\n')
        except (StopIteration, OSError):
            pass
        if body:
            import email
            from email import policy
            m = email.message_from_bytes(body.replace(b'\r\n', b'\n'), policy=policy.default)
            mails.append('Subject: %s\n%s' % (m['Subject'], m.get_content()))
        c.close()

threading.Thread(target=serve, daemon=True).start()

cfg = {'router_ip4': '192.168.100.193', 'whitelist_timeout': 18000,
       'knock_notify': {'enabled': True, 'wan_only': True, 'smtp_host': '127.0.0.1',
                        'smtp_port': port, 'smtp_security': 'plain',
                        'smtp_user': 'me@qq.com', 'to_email': 'me@qq.com', 'cooldown_seconds': 60}}
n = knock_notify.KnockNotifier(lambda: cfg, secret_path=SECRET)
n.start()
time.sleep(8)
n.stop()

ok = True
def chk(name, cond):
    global ok; ok &= bool(cond); print(('[PASS] ' if cond else '[FAIL] ') + name)

st = n.status()
chk('监听线程已启动且 logread 可用', st['logread_available'])
chk('共收到 2 封邮件（LAN 被 wan_only 过滤；同 IP 冷却去重；IPv6 单独一封）', len(mails) == 2)
joined = '\n'.join(mails)
chk('IPv4 来源 183.141.10.20 的邮件', '183.141.10.20' in joined)
chk('IPv6 来源 240e:3b4:1::1 的邮件', '240e:3b4:1::1' in joined)
chk('无 LAN 来源邮件', '192.168.100.50' not in joined)
chk('无步骤3误报邮件', '9.9.9.9' not in joined)
chk('授权码明文未出现在邮件里', 'sim-auth-code-1234' not in joined)
print('last_sent =', st['last_sent'], '| last_error =', repr(st['last_error']))
if mails: print('--- 邮件样例 ---\n' + mails[0][:700])
sys.exit(0 if ok else 1)
