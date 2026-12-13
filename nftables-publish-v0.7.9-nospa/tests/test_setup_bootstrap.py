#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一键装机脚本的「全新机一条命令部署」能力：远程下载、自举、精简拷贝。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/test_setup_bootstrap.py

测什么
------
2026-12-13 在 .163 实测出来的三条硬事实，直接决定「一条命令能不能装上」：

1. /overlay 只剩 79.5M，/tmp 有 492.7M
   ⇒ 安装包必须落 /tmp；装到设备上的只留运行必需项，
     tests/、.git/、报告/ 会把 80MB 的 overlay 撑爆。
2. 系统自带 wget（= uclient-fetch）、tar、gzip、CA 证书，**没有 curl**
   ⇒ 下载助手必须同时认 curl 与 uclient-fetch/wget，
     而且只能用三家都认的参数（-q -T -O）——
     GNU wget 专属参数（--timeout/--tries/--retry-connrefused）
     在 busybox uclient-fetch 上直接报错退出。
3. github.com 主站直连超时，但 codeload.github.com 直连秒通
   ⇒ 包从 codeload 拿，github.com 的 archive 地址留作备用。

为什么是真跑 shell 而不是 grep 源码
----------------------------------
「优先用 codeload」「只用 -q -T -O」「不拷 tests/」这类约束，
写成文本断言的话换个写法照样通过（本仓库踩过的 M15/M29 锚点失配
就是同一个道理：断言看着在，其实在测别的东西）。
所以这里把 setup.sh 的函数 source 起来**真的跑一遍**，看：
  · 实际调用了哪个下载器、带了哪些参数、请求了哪个 URL；
  · 拷完之后安装目录里到底有什么文件。

注意：本文件**只读** setup/setup.sh，所有产物都写在临时目录里：
  不碰 /opt/nftables-web-v2，不碰 /etc/nftables，不碰任何真机。
"""
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETUP = os.path.join(ROOT, 'setup', 'setup.sh')

PASS, FAIL = [], []


def check(name, ok, detail=''):
    (PASS if ok else FAIL).append(name)
    print(('  [PASS] ' if ok else '  [FAIL] ') + name
          + (f'  — {detail}' if detail else ''))


def sec(title):
    print(f'\n=== {title} ===')


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


def walk_files(root):
    """列出 root 下所有文件（绝对路径）。"""
    out = []
    for dp, _, fns in os.walk(root):
        for fn in fns:
            out.append(os.path.join(dp, fn))
    return out


# ------------------------------------------------------------
# 真跑 shell 的测试台（与 test_setup_resume.py 同一套路）
# ------------------------------------------------------------

def make_lib(tmpdir):
    """生成一份去掉 main 调用的 setup.sh 副本，供 source 用。"""
    lines = read(SETUP).split('\n')
    while lines and lines[-1].strip() == '':
        lines.pop()
    assert lines[-1].strip() == 'main "$@"', f'末行不是 main 调用，而是: {lines[-1]!r}'
    lines.pop()
    lib = os.path.join(tmpdir, 'setup-lib.sh')
    with open(lib, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    return lib


def sh_snippet(lib, body, env=None, timeout=180):
    """source setup.sh 的函数后执行 body，返回 (rc, 输出)。"""
    with tempfile.TemporaryDirectory() as td:
        script = os.path.join(td, 'snippet.sh')
        with open(script, 'w', encoding='utf-8') as f:
            f.write(
                f'. "{lib}"\n'
                # set +e 必须在 source 之后：setup.sh 开头自带 set -e。
                'set +e\n'
                f'LOG_FILE="{td}/setup.log"\n'
                'CURRENT_STAGE="单元测试阶段"\n'
                + body + '\n'
            )
        e = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', **(env or {})}
        r = subprocess.run(['sh', script], capture_output=True, text=True,
                           timeout=timeout, env=e, stdin=subprocess.DEVNULL)
        return r.returncode, (r.stdout + r.stderr)


# ------------------------------------------------------------
# 假下载器
# ------------------------------------------------------------

# 只记录参数，并把 -o/-O 指定的文件建出来（假装下载成功）
FAKE_DOWNLOADER = '''#!/bin/sh
printf 'PROG=%s\n' "$(basename "$0")" >> "$FAKE_ARGS_FILE"
for a in "$@"; do printf 'ARG=%s\n' "$a" >> "$FAKE_ARGS_FILE"; done
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ] || [ "$prev" = "-O" ]; then out="$a"; fi
  prev="$a"
done
if [ -n "$out" ]; then : > "$out"; fi
exit 0
'''

# codeload 上失败、备用源上给包（用来验「主源挂了要换备用源」）
FAKE_CURL_ARCHIVE = '''#!/bin/sh
printf 'PROG=%s\n' "$(basename "$0")" >> "$FAKE_ARGS_FILE"
for a in "$@"; do printf 'ARG=%s\n' "$a" >> "$FAKE_ARGS_FILE"; done
out=""
prev=""
url=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  case "$a" in http*) url="$a" ;; esac
  prev="$a"
done
case "$url" in
  *codeload.github.com*)
      echo "curl: (28) timeout" >&2
      exit 28
      ;;
esac
if [ -n "$out" ]; then cp "$FAKE_TARBALL" "$out"; fi
exit 0
'''

# 正常提供 tarball 的假 curl
FAKE_CURL_OK = '''#!/bin/sh
printf 'PROG=%s\n' "$(basename "$0")" >> "$FAKE_ARGS_FILE"
for a in "$@"; do printf 'ARG=%s\n' "$a" >> "$FAKE_ARGS_FILE"; done
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
if [ -n "$out" ]; then cp "$FAKE_TARBALL" "$out"; fi
exit 0
'''


def make_bin(exclude=(), extra=None):
    """造一个 PATH 目录：系统命令的软链（去掉 exclude 里的），外加 extra 里的假命令。"""
    d = tempfile.mkdtemp(prefix='fakebin-')
    seen = set()
    for p in os.environ.get('PATH', '').split(os.pathsep):
        if not p or not os.path.isdir(p):
            continue
        for name in sorted(os.listdir(p)):
            if name in exclude or name in seen:
                continue
            src = os.path.join(p, name)
            if not os.path.isfile(src):
                continue
            try:
                os.symlink(src, os.path.join(d, name))
                seen.add(name)
            except OSError:
                pass
    for name, body in (extra or {}).items():
        path = os.path.join(d, name)
        # 同名的系统命令已经被软链进来了 ⇒ 先摘掉，否则会写穿到真身上去。
        if os.path.islink(path) or os.path.exists(path):
            os.remove(path)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(body)
        os.chmod(path, 0o755)
    return d


def parse_args_file(path):
    """解析假下载器记下的调用记录 -> (程序名, 参数列表)。"""
    prog, args = '', []
    if not os.path.isfile(path):
        return prog, args
    for line in read(path).splitlines():
        if line.startswith('PROG='):
            prog = line[5:]
        elif line.startswith('ARG='):
            args.append(line[4:])
    return prog, args


def urls_of(args):
    return [a for a in args if a.startswith('http')]


# ------------------------------------------------------------
# 造项目树 / tarball
# ------------------------------------------------------------

def make_project_tree(root, with_version=True, extra_files=None):
    """造一个「项目目录」：backend/ + frontend/ 是 locate_project_root 的判据。"""
    os.makedirs(os.path.join(root, 'backend'), exist_ok=True)
    os.makedirs(os.path.join(root, 'frontend'), exist_ok=True)
    os.makedirs(os.path.join(root, 'setup'), exist_ok=True)
    with open(os.path.join(root, 'backend', 'app.py'), 'w', encoding='utf-8') as f:
        f.write('# sandbox app.py\n')
    with open(os.path.join(root, 'frontend', 'index.html'), 'w', encoding='utf-8') as f:
        f.write('<!doctype html>\n')
    with open(os.path.join(root, 'setup', 'setup.sh'), 'w', encoding='utf-8') as f:
        f.write('#!/bin/sh\necho "inner script"\n')
    if with_version:
        with open(os.path.join(root, 'VERSION'), 'w', encoding='utf-8') as f:
            f.write('9.9.9-sandbox\n')
    for rel, body in (extra_files or {}).items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, 'w', encoding='utf-8') as f:
            f.write(body)
    return root


def make_tarball(d, arcname='ghost-firewall-main', files=None):
    """把 files（相对路径 -> 内容）打成 tar.gz，解开是一层 arcname 目录。"""
    tree = os.path.join(d, 'tarroot')
    for rel, body in (files or {}).items():
        full = os.path.join(tree, arcname, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, 'w', encoding='utf-8') as f:
            f.write(body)
    tarpath = os.path.join(d, 'archive.tar.gz')
    with tarfile.open(tarpath, 'w:gz') as tf:
        tf.add(os.path.join(tree, arcname), arcname=arcname)
    return tarpath


TMP = tempfile.mkdtemp(prefix='setup-bootstrap-test-')
LIB = make_lib(TMP)
DST = os.path.join(TMP, 'dst')
TMPDIRS = []

try:
    # ============================================================
    sec('1. fetch_url：curl / uclient-fetch / wget 都认，但只用三家都懂的参数')
    # ============================================================

    d = make_bin(extra={'curl': FAKE_DOWNLOADER})
    af = os.path.join(d, 'args.txt')
    rc, out = sh_snippet(LIB,
                         'fetch_url "https://example.com/a.tar.gz" "/tmp/x.out" 120\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af})
    prog, args = parse_args_file(af)
    joined = ' '.join(args)
    check('有 curl 时用 curl', prog == 'curl', f'实际用的是 {prog!r}')
    check('curl 带 --connect-timeout 30', '--connect-timeout 30' in joined, joined[:160])
    check('curl 带 --max-time <传入的超时>', '--max-time 120' in joined, joined[:160])
    check('curl 带 --retry 2 --retry-delay 3', '--retry 2 --retry-delay 3' in joined, joined[:160])
    check('curl 带 -fsSL -o <输出文件>', '-fsSL -o /tmp/x.out' in joined, joined[:160])
    check('curl 请求的 URL 原样传下去', 'https://example.com/a.tar.gz' in args, joined[:160])

    d = make_bin(exclude=('curl',), extra={'uclient-fetch': FAKE_DOWNLOADER})
    af = os.path.join(d, 'args.txt')
    rc, out = sh_snippet(LIB,
                         'fetch_url "https://example.com/a.tar.gz" "/tmp/x.out" 90\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af})
    prog, args = parse_args_file(af)
    joined = ' '.join(args)
    check('没有 curl 时改用 uclient-fetch', prog == 'uclient-fetch', f'实际用的是 {prog!r}')
    check('uclient-fetch 用 -q -T -O（uclient-fetch 兼容参数）',
          '-q -T 90 -O /tmp/x.out' in joined, joined[:160])
    check('uclient-fetch 路径上没有 GNU wget 专属参数',
          '--timeout' not in joined and '--tries' not in joined
          and '--retry-connrefused' not in joined, joined[:160])

    d = make_bin(exclude=('curl', 'uclient-fetch'), extra={'wget': FAKE_DOWNLOADER})
    af = os.path.join(d, 'args.txt')
    rc, out = sh_snippet(LIB,
                         'fetch_url "https://example.com/a.tar.gz" "/tmp/x.out" 45\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af})
    prog, args = parse_args_file(af)
    joined = ' '.join(args)
    check('只剩 wget 时用 wget', prog == 'wget', f'实际用的是 {prog!r}')
    check('wget 用 -q -T -O（不用 GNU 专属参数）', '-q -T 45 -O /tmp/x.out' in joined, joined[:160])

    d = make_bin(exclude=('curl', 'uclient-fetch', 'wget'))
    rc, out = sh_snippet(LIB,
                         'fetch_url "https://example.com/a.tar.gz" "/tmp/x.out" 30\n',
                         env={'PATH': d})
    check('一个下载器都没有时返回非 0（不静默当成功）', rc != 0, f'rc={rc}')

    # GH_PROXY
    d = make_bin(extra={'curl': FAKE_DOWNLOADER})
    af = os.path.join(d, 'args.txt')
    rc, out = sh_snippet(LIB,
                         'fetch_url "https://example.com/a.tar.gz" "/tmp/x.out" 60\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af,
                              'GH_PROXY': 'https://gh.example.com/'})
    prog, args = parse_args_file(af)
    got = urls_of(args)
    check('GH_PROXY 非空且是 https:// 时拼前缀',
          bool(got) and got[0] == 'https://gh.example.com/https://example.com/a.tar.gz',
          f'实际请求 {got}')
    check('代理前缀末尾的斜杠被规范化（不出现双斜杠）',
          bool(got) and '//' not in got[0].split('https://', 2)[1], f'实际请求 {got}')

    d = make_bin(extra={'curl': FAKE_DOWNLOADER})
    af = os.path.join(d, 'args.txt')
    rc, out = sh_snippet(LIB,
                         'fetch_url "http://example.com/a.tar.gz" "/tmp/x.out" 60\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af,
                              'GH_PROXY': 'https://gh.example.com'})
    prog, args = parse_args_file(af)
    got = urls_of(args)
    check('非 https:// 的目标不拼代理前缀',
          bool(got) and got[0] == 'http://example.com/a.tar.gz', f'实际请求 {got}')

    d = make_bin(extra={'curl': FAKE_DOWNLOADER})
    af = os.path.join(d, 'args.txt')
    rc, out = sh_snippet(LIB,
                         'fetch_url "https://example.com/a.tar.gz" "/tmp/x.out" 60\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af, 'GH_PROXY': ''})
    prog, args = parse_args_file(af)
    got = urls_of(args)
    check('GH_PROXY 为空时不拼前缀',
          bool(got) and got[0] == 'https://example.com/a.tar.gz', f'实际请求 {got}')

    # ============================================================
    sec('2. locate_project_root：四种布局都要认')
    # ============================================================

    base = os.path.join(TMP, 'case-a')
    make_project_tree(base)
    rc, out = sh_snippet(LIB, 'locate_project_root "$BASE"\n', env={'BASE': base})
    check('布局 a：base 本身有 backend/+frontend/ 时返回 base',
          rc == 0 and base in out.splitlines(), out.strip()[-120:])

    base = os.path.join(TMP, 'case-b')
    make_project_tree(os.path.join(base, 'nftables-publish-v0.7.9-nospa'))
    rc, out = sh_snippet(LIB, 'locate_project_root "$BASE"\n', env={'BASE': base})
    want = os.path.join(base, 'nftables-publish-v0.7.9-nospa')
    check('布局 b：base/项目名 是项目根时返回该路径',
          rc == 0 and want in out.splitlines(), out.strip()[-120:])

    base = os.path.join(TMP, 'case-c')
    make_project_tree(os.path.join(base, 'ghost-firewall-main'))
    rc, out = sh_snippet(LIB, 'locate_project_root "$BASE"\n', env={'BASE': base})
    want = os.path.join(base, 'ghost-firewall-main')
    check('布局 c：base 下一级子目录是项目根时返回该路径',
          rc == 0 and want in out.splitlines(), out.strip()[-120:])

    # 布局 d：codeload 真机布局 —— 归档名下面还有一层项目名。
    # 2026-12-14 在 .163 实测踩中：只认一层的旧实现到这儿就返回非 0，
    # 全新机一条命令直接装不上。
    base = os.path.join(TMP, 'case-d')
    make_project_tree(os.path.join(base, 'ghost-firewall-main',
                                   'nftables-publish-v0.7.9-nospa'))
    rc, out = sh_snippet(LIB, 'locate_project_root "$BASE"\n', env={'BASE': base})
    want = os.path.join(base, 'ghost-firewall-main', 'nftables-publish-v0.7.9-nospa')
    check('布局 d：base/归档名/项目名 是项目根时返回该路径（codeload 真机布局）',
          rc == 0 and want in out.splitlines(), out.strip()[-120:])

    base = os.path.join(TMP, 'case-none')
    os.makedirs(base, exist_ok=True)
    rc, out = sh_snippet(LIB, 'locate_project_root "$BASE"\n', env={'BASE': base})
    check('四种布局都不匹配时返回非 0', rc != 0, f'rc={rc}')

    # ============================================================
    sec('3. 精简拷贝：只带运行必需项')
    # ============================================================

    src = os.path.join(TMP, 'copy-src')
    make_project_tree(src, with_version=True, extra_files={
        'README.md': '# readme\n',
        'CHANGELOG.md': '# changelog\n',
        'tests/test_x.py': '# 不该被拷走\n',
        '.git/config': '[core]\n',
        '报告/说明.md': '# 报告不该被拷走\n',
        '01-代码/x.py': '# 代码目录不该被拷走\n',
        'backend/__pycache__/app.cpython-311.pyc': 'PYC\n',
        'backend/app.pyc': 'PYC2\n',
    })
    dst = os.path.join(TMP, 'copy-dst')
    rc, out = sh_snippet(LIB,
                         'copy_runtime_files "$SRC" "$DST"\n',
                         env={'SRC': src, 'DST': dst})
    check('copy_runtime_files 退出码为 0', rc == 0, out[-200:])
    for rel in ('backend/app.py', 'frontend/index.html', 'setup/setup.sh',
                'VERSION', 'README.md', 'CHANGELOG.md'):
        check(f'运行必需项 {rel} 拷过去了', os.path.isfile(os.path.join(dst, rel)))
    for rel in ('tests', '.git', '报告', '01-代码'):
        check(f'{rel}/ 绝对不能拷过去', not os.path.exists(os.path.join(dst, rel)))
    check('__pycache__ 没留在安装目录里',
          not os.path.exists(os.path.join(dst, 'backend', '__pycache__')))
    pycs = [p for p in walk_files(dst) if p.endswith('.pyc')]
    check('*.pyc 没留在安装目录里', not pycs, f'残留: {pycs}')

    # ============================================================
    sec('4. VERSION：源目录的优先，绝不用 unknown 覆盖')
    # ============================================================

    src = os.path.join(TMP, 'ver-src')
    make_project_tree(src, with_version=True)
    dst = os.path.join(TMP, 'ver-dst')
    rc, out = sh_snippet(LIB,
                         'INSTALL_DIR="$DST"\nARG_LOCAL="$SRC"\nARG_FORCE=1\n'
                         'VERSION="unknown"\ndeploy_project >/dev/null 2>&1\n',
                         env={'SRC': src, 'DST': dst})
    vf = os.path.join(dst, 'VERSION')
    check('源目录有 VERSION 时装进去的是源里的内容',
          os.path.isfile(vf) and read(vf).strip() == '9.9.9-sandbox',
          f'实际: {read(vf).strip() if os.path.isfile(vf) else "<没有>"}')

    src = os.path.join(TMP, 'ver-src-nov')
    make_project_tree(src, with_version=False)
    dst = os.path.join(TMP, 'ver-dst-nov')
    rc, out = sh_snippet(LIB,
                         'INSTALL_DIR="$DST"\nARG_LOCAL="$SRC"\nARG_FORCE=1\n'
                         'VERSION="unknown"\ndeploy_project >/dev/null 2>&1\n',
                         env={'SRC': src, 'DST': dst})
    written = os.path.join(dst, 'VERSION')
    check('源里没有 VERSION 且版本未知时不写 unknown',
          not os.path.exists(written),
          f'实际写了: {read(written).strip() if os.path.exists(written) else "<没写>"}')

    src = os.path.join(TMP, 'ver-src-known')
    make_project_tree(src, with_version=False)
    dst = os.path.join(TMP, 'ver-dst-known')
    rc, out = sh_snippet(LIB,
                         'INSTALL_DIR="$DST"\nARG_LOCAL="$SRC"\nARG_FORCE=1\n'
                         'VERSION="1.2.3"\ndeploy_project >/dev/null 2>&1\n',
                         env={'SRC': src, 'DST': dst})
    vf = os.path.join(dst, 'VERSION')
    check('源里没有 VERSION 但脚本知道版本时写脚本自己的版本',
          os.path.isfile(vf) and read(vf).strip() == '1.2.3',
          f'实际: {read(vf).strip() if os.path.isfile(vf) else "<没有>"}')

    # ============================================================
    sec('5. GitHub 分支：codeload 优先，github.com archive 备用')
    # ============================================================

    tarball = make_tarball(TMP, files={
        'backend/app.py': '# sandbox app.py\n',
        'frontend/index.html': '<!doctype html>\n',
        'setup/setup.sh': '#!/bin/sh\necho inner\n',
        'VERSION': '9.9.9-tar\n',
    })

    d = make_bin(extra={'curl': FAKE_CURL_OK})
    af = os.path.join(d, 'args.txt')
    dst = os.path.join(TMP, 'gh-dst')
    rc, out = sh_snippet(LIB,
                         'INSTALL_DIR="$DST"\nARG_LOCAL=""\nARG_FORCE=1\n'
                         'deploy_project >/dev/null 2>&1\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af, 'FAKE_TARBALL': tarball,
                              'DST': dst})
    got = urls_of(parse_args_file(af)[1])
    check('第一个请求走 codeload.github.com',
          bool(got) and got[0].startswith('https://codeload.github.com/'), f'实际请求 {got}')
    check('codeload 的路径是 tar.gz/refs/heads/main',
          bool(got) and got[0].endswith('/tar.gz/refs/heads/main'), f'实际请求 {got}')
    check('GitHub 分支把代码装进了安装目录',
          os.path.isfile(os.path.join(dst, 'backend', 'app.py')))
    gv = os.path.join(dst, 'VERSION')
    check('GitHub 分支用源包里的 VERSION（不是脚本自己的 unknown）',
          os.path.isfile(gv) and read(gv).strip() == '9.9.9-tar',
          f'实际: {read(gv).strip() if os.path.isfile(gv) else "<没有>"}')

    d = make_bin(extra={'curl': FAKE_CURL_ARCHIVE})
    af = os.path.join(d, 'args.txt')
    dst = os.path.join(TMP, 'gh-dst2')
    rc, out = sh_snippet(LIB,
                         'INSTALL_DIR="$DST"\nARG_LOCAL=""\nARG_FORCE=1\n'
                         'deploy_project >/dev/null 2>&1\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af, 'FAKE_TARBALL': tarball,
                              'DST': dst})
    got = urls_of(parse_args_file(af)[1])
    check('主源失败时改请求 github.com 的 archive 地址',
          len(got) >= 2 and got[1].startswith('https://github.com/')
          and got[1].endswith('/archive/refs/heads/main.tar.gz'),
          f'实际请求 {got}')
    check('换源之后照样装上了', os.path.isfile(os.path.join(dst, 'backend', 'app.py')))

    d = make_bin(extra={'curl': FAFA_NOOP}) if False else make_bin(extra={'curl': FAKE_CURL_OK})
    af = os.path.join(d, 'args.txt')
    dst = os.path.join(TMP, 'gh-dst3')
    rc, out = sh_snippet(LIB,
                         'INSTALL_DIR="$DST"\nARG_LOCAL=""\nARG_FORCE=1\n'
                         'deploy_project >/dev/null 2>&1\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af, 'FAKE_TARBALL': tarball,
                              'DST': dst, 'GH_PROXY': 'https://gh.example.com'})
    got = urls_of(parse_args_file(af)[1])
    check('GitHub 分支也走代理前缀（GH_PROXY 生效）',
          bool(got) and got[0].startswith('https://gh.example.com/https://codeload.github.com/'),
          f'实际请求 {got}')

    # ============================================================
    sec('6. 自举：单文件 setup.sh 能把整棵树拉下来并交给仓库里的脚本')
    # ============================================================

    inner = ('#!/bin/sh\n'
             'echo "INNER_ARGS=$*"\n'
             'echo "INNER_BOOTSTRAPPED=${_NFTWEB_BOOTSTRAPPED:-0}"\n'
             'echo "INNER_TMP=${_NFTWEB_BOOTSTRAP_TMP:-}"\n')
    tarball = make_tarball(TMP, files={
        'backend/app.py': '# sandbox app.py\n',
        'frontend/index.html': '<!doctype html>\n',
        'setup/setup.sh': inner,
        'VERSION': '9.9.9-bootstrap\n',
    })

    d = make_bin(extra={'curl': FAKE_CURL_OK})
    af = os.path.join(d, 'args.txt')
    rc, out = sh_snippet(LIB,
                         'ARG_VERSION=""\nARG_LOCAL=""\n'
                         'bootstrap_from_github --force\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af, 'FAKE_TARBALL': tarball})
    got = urls_of(parse_args_file(af)[1])
    check('自举走 codeload.github.com',
          bool(got) and got[0].startswith('https://codeload.github.com/'), f'实际请求 {got}')
    check('自举的 URL 是 tar.gz/refs/heads/main',
          bool(got) and got[0].endswith('/tar.gz/refs/heads/main'), f'实际请求 {got}')
    check('自举把 _NFTWEB_BOOTSTRAPPED 传给了内层脚本',
          'INNER_BOOTSTRAPPED=1' in out, out[-300:])
    m = [ln for ln in out.splitlines() if ln.startswith('INNER_ARGS=')]
    tmp_dir = ''
    for ln in out.splitlines():
        if ln.startswith('INNER_TMP='):
            tmp_dir = ln.split('=', 1)[1].strip()
    if tmp_dir:
        TMPDIRS.append(tmp_dir)
    check('自举用 --local 把项目根交给内层脚本',
          bool(m) and '--local' in m[0] and bool(tmp_dir) and tmp_dir in m[0],
          m[0] if m else '内层脚本没被调用')

    d = make_bin(extra={'curl': FAKE_CURL_OK})
    af = os.path.join(d, 'args.txt')
    rc, out = sh_snippet(LIB,
                         'ARG_VERSION="v1.2.3"\nARG_LOCAL=""\n'
                         'bootstrap_from_github\n',
                         env={'PATH': d, 'FAKE_ARGS_FILE': af, 'FAKE_TARBALL': tarball})
    got = urls_of(parse_args_file(af)[1])
    check('tag 模式走 tar.gz/refs/tags/<tag>',
          bool(got) and got[0].endswith('/tar.gz/refs/tags/v1.2.3'), f'实际请求 {got}')
    # 内层脚本是沙箱里的桩，它不会清理临时目录 ⇒ 这里登记下来由测试清。
    for ln in out.splitlines():
        if ln.startswith('INNER_TMP='):
            _t = ln.split('=', 1)[1].strip()
            if _t:
                TMPDIRS.append(_t)

    # ============================================================
    sec('7. 自举临时目录的清理')
    # ============================================================

    d = '/tmp/nftweb-bootstrap.cleanup-test'
    os.makedirs(d, exist_ok=True)
    rc, out = sh_snippet(LIB,
                         '_NFTWEB_BOOTSTRAP_TMP="$BOOTTMP"\non_exit 0\n',
                         env={'BOOTTMP': d})
    check('on_exit 清掉 /tmp/nftweb-bootstrap.* 的自举临时目录',
          not os.path.exists(d), f'{d} 还在')

    other = os.path.join(TMP, 'not-ours')
    os.makedirs(other, exist_ok=True)
    rc, out = sh_snippet(LIB,
                         '_NFTWEB_BOOTSTRAP_TMP="$BOOTTMP"\non_exit 0\n',
                         env={'BOOTTMP': other})
    check('非 /tmp/nftweb-bootstrap.* 的路径不会被误删', os.path.isdir(other))

    # 前缀不在开头（只是路径里含这段字样）也不能删
    looks_like = os.path.join(TMP, 'sub', 'nftweb-bootstrap.lookalike')
    os.makedirs(looks_like, exist_ok=True)
    rc, out = sh_snippet(LIB,
                         '_NFTWEB_BOOTSTRAP_TMP="$BOOTTMP"\non_exit 0\n',
                         env={'BOOTTMP': looks_like})
    check('前缀不在开头的同名目录不会被误删', os.path.isdir(looks_like))

    real = '/tmp/nftweb-bootstrap.cleanup-test-real'
    os.makedirs(real, exist_ok=True)
    rc, out = sh_snippet(LIB,
                         '_NFTWEB_BOOTSTRAP_TMP="$BOOTTMP"\non_exit 0\n',
                         env={'BOOTTMP': real})
    check('/tmp/nftweb-bootstrap.* 前缀的目录会被清掉', not os.path.exists(real))

finally:
    for _d in TMPDIRS:
        shutil.rmtree(_d, ignore_errors=True)
    shutil.rmtree(TMP, ignore_errors=True)

print()
print('=' * 60)
print(f'通过 {len(PASS)} 条，失败 {len(FAIL)} 条')
if FAIL:
    for _f in FAIL:
        print('  [FAIL] ' + _f)
    sys.exit(1)
print('[OK] 全部通过')
sys.exit(0)
