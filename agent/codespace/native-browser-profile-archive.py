#!/usr/bin/env python3
"""Trusted controller only: bounded native Chromium profile archive using stdlib tarfile.
No cookie parsing, no network, no external paths. Only a closed private profile.
"""
import os, pathlib, stat, sys, tarfile
MAX_BYTES = 192 * 1024 * 1024
MAX_FILES = 12000

def name_ok(name):
    p = pathlib.PurePosixPath(name)
    return (not p.is_absolute() and p.parts and p.parts[0] == 'profile' and
            len(name.encode('utf-8')) <= 1024 and all(x not in ('', '.', '..') for x in p.parts) and
            all(ord(c) >= 32 and ord(c) != 127 for c in name) and str(p) == name)

# Retain site storage, not login-password databases, autofill, browsing history,
# download contents, tab/form recovery, extensions, or other profile files.
SITE_DIRS = ('profile/Default/Local Storage', 'profile/Default/IndexedDB',
             'profile/Default/Storage', 'profile/Default/Service Worker',
             'profile/Default/File System', 'profile/Default/WebStorage')
SITE_FILES = ('profile/Local State', 'profile/Default/Cookies',
              'profile/Default/Network/Cookies')
ANCESTORS = ('profile', 'profile/Default', 'profile/Default/Network')

def selected(name):
    return (name in ANCESTORS or name in SITE_FILES or
            any(name == p + suffix for p in SITE_FILES[1:] for suffix in ('-wal','-shm','-journal')) or
            any(name == p or name.startswith(p+'/') for p in SITE_DIRS))

def check(entries):
    total = 0
    seen = set()
    checked = []
    for name, kind, size in entries:
        if not name_ok(name) or not selected(name) or name in seen or kind not in ('dir', 'file') or size < 0:
            raise ValueError('unsafe_profile_member')
        if name in ANCESTORS and kind != 'dir':
            raise ValueError('unsafe_profile_member')
        seen.add(name)
        checked.append((name,kind,size))
        total += size
        if len(seen) > MAX_FILES or total > MAX_BYTES:
            raise ValueError('profile_archive_limit')
    if 'profile' not in seen:
        raise ValueError('profile_root_missing')
    return checked

def members(root):
    def walk(p, name):
        if not selected(name):
            return
        st = p.lstat()
        if st.st_uid != os.getuid() or stat.S_ISLNK(st.st_mode) or (not stat.S_ISREG(st.st_mode) and not stat.S_ISDIR(st.st_mode)) or (stat.S_ISREG(st.st_mode) and st.st_nlink != 1):
            raise ValueError('unsafe_profile_file')
        if stat.S_ISDIR(st.st_mode):
            yield (name, 'dir', 0)
            for child in p.iterdir():
                yield from walk(child, name+'/'+child.name)
        else:
            yield (name, 'file', st.st_size)
    yield from walk(root, 'profile')

def main():
    op, raw = sys.argv[1:]
    root = pathlib.Path(raw)
    if not root.is_absolute() or root.name != 'profile' or root.is_symlink():
        raise ValueError('invalid_profile_root')
    if op == 'pack':
        entries = check(members(root))
        with tarfile.open(fileobj=sys.stdout.buffer, mode='w|', format=tarfile.PAX_FORMAT) as f:
            for name, kind, size in entries:
                src = root.parent / name
                f.add(src, arcname=name, recursive=False, filter=lambda m: m.replace(uid=0,gid=0,uname='',gname='',mode=0o700 if m.isdir() else 0o600,deep=False) if (name_ok(m.name) and selected(m.name) and (m.isdir() or m.isfile())) else (_ for _ in ()).throw(ValueError('unsafe_profile_member')))
    elif op == 'unpack':
        # Age output is authenticated; still reject unsafe tar structures even for a
        # malformed archive. Decrypt to a private, bounded tmpfs file first.
        archive = root.parent / 'restore.tar'
        if root.exists() or archive.is_symlink() or archive.stat().st_size > MAX_BYTES + 32*1024*1024:
            raise ValueError('invalid_restore_target')
        with tarfile.open(archive, mode='r:') as f:
            entries = []
            for entry in f:
                entries.append(entry)
                if len(entries) > MAX_FILES:
                    raise ValueError('profile_archive_limit')
            check((m.name, 'dir' if m.isdir() else 'file' if m.isfile() else 'unsafe', m.size) for m in entries)
            if not entries or not entries[0].isdir() or entries[0].name != 'profile':
                raise ValueError('invalid_profile_root')
            f.extractall(root.parent, members=entries, filter='data')
        check(members(root))
        os.chmod(root, 0o700)
    else:
        raise ValueError('invalid_archive_operation')

if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Do not log paths, profile contents or archive member names.
        print('native_profile_archive_rejected', file=sys.stderr)
        sys.exit(1)
