#!/usr/bin/env python

# Copyright (C) 2003-2007  Robey Pointer <robeypointer@gmail.com>
#
# This file is part of paramiko.
#
# Paramiko is free software; you can redistribute it and/or modify it under the
# terms of the GNU Lesser General Public License as published by the Free
# Software Foundation; either version 2.1 of the License, or (at your option)
# any later version.
#
# Paramiko is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with Paramiko; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301 USA.


import base64
from binascii import hexlify
import getpass
import os
import select
import socket
import sys
import time
import traceback

import paramiko

try:
    import interactive
except ImportError:
    from . import interactive


def format_key_fingerprint(key):
    """
    Format a key's fingerprint in the modern hash:base64 format,
    matching OpenSSH's default display style (e.g. SHA256:abcdef...).
    """
    digest = key.get_fingerprint()
    algo_name = key.HASH_ALGORITHM.__name__.upper()
    b64 = base64.b64encode(digest).decode("ascii").rstrip("=")
    return "{}:{}".format(algo_name, b64)


def detect_key_type(path):
    """
    Auto-detect the SSH key type from a private key file.
    Returns (type_name, key_class) or (None, None) if unrecognized.
    """
    key_types = [
        ("RSA", paramiko.RSAKey),
        ("ECDSA", paramiko.ECDSAKey),
        ("Ed25519", paramiko.Ed25519Key),
    ]
    for name, cls in key_types:
        try:
            cls.from_private_key_file(path)
            return name, cls
        except paramiko.PasswordRequiredException:
            # Found the right type but needs a password
            return name, cls
        except Exception:
            continue
    return None, None


def display_host_key_info(key):
    """Display detailed information about a remote server's host key."""
    print("  Key type: {}".format(key.get_name()))
    print("  Key size: {} bits".format(key.get_bits()))
    print("  Fingerprint: {}".format(format_key_fingerprint(key)))


def agent_auth(transport, username):
    """
    Attempt to authenticate to the given transport using any of the private
    keys available from an SSH agent.
    """

    agent = paramiko.Agent()
    agent_keys = agent.get_keys()
    if len(agent_keys) == 0:
        return

    for key in agent_keys:
        print(
            "Trying ssh-agent key {} ({})".format(
                format_key_fingerprint(key), key.get_name()
            )
        )
        try:
            transport.auth_publickey(username, key)
            print("... success!")
            return
        except paramiko.SSHException:
            print("... nope.")


def manual_auth(username, hostname, transport):
    default_auth = "p"
    auth = input(
        "Auth by (p)assword, (r)sa key, (e)cdsa key, "
        "e(d)25519 key, or (a)uto-detect key? [%s] " % default_auth
    )
    if len(auth) == 0:
        auth = default_auth

    if auth in ("r", "e", "d"):
        key_info = {
            "r": (
                "RSA",
                os.path.join(os.environ["HOME"], ".ssh", "id_rsa"),
                paramiko.RSAKey,
            ),
            "e": (
                "ECDSA",
                os.path.join(os.environ["HOME"], ".ssh", "id_ecdsa"),
                paramiko.ECDSAKey,
            ),
            "d": (
                "Ed25519",
                os.path.join(os.environ["HOME"], ".ssh", "id_ed25519"),
                paramiko.Ed25519Key,
            ),
        }
        type_name, default_path, key_class = key_info[auth]
        path = input("{} key [{}]: ".format(type_name, default_path))
        if len(path) == 0:
            path = default_path
        try:
            key = key_class.from_private_key_file(path)
        except paramiko.PasswordRequiredException:
            password = getpass.getpass("{} key password: ".format(type_name))
            key = key_class.from_private_key_file(path, password)
        transport.auth_publickey(username, key)
    elif auth == "a":
        default_paths = [
            os.path.join(os.environ["HOME"], ".ssh", "id_rsa"),
            os.path.join(os.environ["HOME"], ".ssh", "id_ecdsa"),
            os.path.join(os.environ["HOME"], ".ssh", "id_ed25519"),
        ]
        path = input("Key file path (auto-detect type): ")
        if len(path) == 0:
            for p in default_paths:
                if os.path.isfile(p):
                    path = p
                    break
        if not path:
            print("*** No key file found.")
            return
        type_name, key_class = detect_key_type(path)
        if key_class is None:
            print("*** Unable to determine key type for: {}".format(path))
            return
        print("Detected {} key".format(type_name))
        try:
            key = key_class.from_private_key_file(path)
        except paramiko.PasswordRequiredException:
            password = getpass.getpass("{} key password: ".format(type_name))
            key = key_class.from_private_key_file(path, password)
        transport.auth_publickey(username, key)
    else:
        pw = getpass.getpass("Password for %s@%s: " % (username, hostname))
        transport.auth_password(username, pw)


# setup logging
paramiko.util.log_to_file("demo.log")

username = ""
if len(sys.argv) > 1:
    hostname = sys.argv[1]
    if hostname.find("@") >= 0:
        username, hostname = hostname.split("@")
else:
    hostname = input("Hostname: ")
if len(hostname) == 0:
    print("*** Hostname required.")
    sys.exit(1)
port = 22
if hostname.find(":") >= 0:
    hostname, portstr = hostname.split(":")
    port = int(portstr)

# now connect
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((hostname, port))
except Exception as e:
    print("*** Connect failed: " + str(e))
    traceback.print_exc()
    sys.exit(1)

try:
    t = paramiko.Transport(sock)
    try:
        t.start_client()
    except paramiko.SSHException:
        print("*** SSH negotiation failed.")
        sys.exit(1)

    try:
        keys = paramiko.util.load_host_keys(
            os.path.expanduser("~/.ssh/known_hosts")
        )
    except IOError:
        try:
            keys = paramiko.util.load_host_keys(
                os.path.expanduser("~/ssh/known_hosts")
            )
        except IOError:
            print("*** Unable to open host keys file")
            keys = {}

    # check server's host key -- this is important.
    key = t.get_remote_server_key()
    print("*** Remote host key details:")
    display_host_key_info(key)
    if hostname not in keys:
        print("*** WARNING: Unknown host key!")
    elif key.get_name() not in keys[hostname]:
        print("*** WARNING: Unknown host key!")
    elif keys[hostname][key.get_name()] != key:
        print("*** WARNING: Host key has changed!!!")
        sys.exit(1)
    else:
        print("*** Host key OK.")

    # get username
    if username == "":
        default_username = getpass.getuser()
        username = input("Username [%s]: " % default_username)
        if len(username) == 0:
            username = default_username

    agent_auth(t, username)
    if not t.is_authenticated():
        manual_auth(username, hostname, t)
    if not t.is_authenticated():
        print("*** Authentication failed. :(")
        t.close()
        sys.exit(1)

    chan = t.open_session()
    chan.get_pty()
    chan.invoke_shell()
    print("*** Here we go!\n")
    interactive.interactive_shell(chan)
    chan.close()
    t.close()

except Exception as e:
    print("*** Caught exception: " + str(e.__class__) + ": " + str(e))
    traceback.print_exc()
    try:
        t.close()
    except:
        pass
    sys.exit(1)
