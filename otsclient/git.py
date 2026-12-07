# Copyright (C) 2016-2018 The OpenTimestamps developers
#
# This file is part of the OpenTimestamps Client.
#
# It is subject to the license terms in the LICENSE file found in the top-level
# directory of this distribution.
#
# No part of the OpenTimestamps Client including this file, may be copied,
# modified, propagated, or distributed except according to the terms contained
# in the LICENSE file.

import base64
import hashlib
import logging
import sys

from opentimestamps.core.timestamp import Timestamp
from opentimestamps.core.serialize import BytesSerializationContext, BytesDeserializationContext

# FIXME: This code should be added to python-opentimestamps, although it needs
# some more refactoring to be ready for that.

ASCII_ARMOR_HEADER = b'-----BEGIN OPENTIMESTAMPS GIT TIMESTAMP-----\n\n'
ASCII_ARMOR_FOOTER = b'-----END OPENTIMESTAMPS GIT TIMESTAMP-----\n'

PGP_ARMOR_HEADER = b'-----BEGIN PGP SIGNATURE-----\n'
PGP_ARMOR_FOOTER = b'-----END PGP SIGNATURE-----\n'


def hash_signed_commit(git_commit, gpg_sig):
    # Note how we use hashlib here: git_commit and gpg_sig could exceed the
    # maximum message size limit in the OpenTimestamps protocol.
    return hashlib.sha256(hashlib.sha256(git_commit).digest()
                          + hashlib.sha256(gpg_sig).digest()).digest()


def write_ascii_armored(timestamp, fd, minor_version):
    ctx = BytesSerializationContext()
    timestamp.serialize(ctx)
    serialized_timestamp = ctx.getbytes()

    fd.write(ASCII_ARMOR_HEADER)

    header = (b'\x01' +  # major
              bytes([minor_version]))
    b64_encoded = base64.standard_b64encode(header + serialized_timestamp)
    for chunk in (b64_encoded[i:i+64] for i in range(0, len(b64_encoded), 64)):
        fd.write(chunk)
        fd.write(b'\n')

    fd.write(ASCII_ARMOR_FOOTER)


def find_stamp_start(gpg_sig):
    """Find where the timestamp starts in a signature carrying one

    The signature must be a single PGP armor block followed by a single
    OpenTimestamps armor block that ends it. Everything before the returned
    offset is what the timestamp covers, and is all that GnuPG may see.

    Returns None if gpg_sig does not have that form.
    """
    stamp_start = gpg_sig.find(ASCII_ARMOR_HEADER)
    if stamp_start == -1:
        return None

    if gpg_sig.find(ASCII_ARMOR_HEADER, stamp_start + 1) != -1:
        return None

    stamp_end = gpg_sig.find(b'\n' + ASCII_ARMOR_FOOTER)
    if stamp_end == -1 or stamp_end + 1 + len(ASCII_ARMOR_FOOTER) != len(gpg_sig):
        return None

    pgp_sig = gpg_sig[0:stamp_start]
    if (not pgp_sig.startswith(PGP_ARMOR_HEADER)
            or not pgp_sig.endswith(PGP_ARMOR_FOOTER)
            or pgp_sig.count(PGP_ARMOR_HEADER) != 1
            or pgp_sig.count(PGP_ARMOR_FOOTER) != 1):
        return None

    return stamp_start


def deserialize_ascii_armored_timestamp(git_commit, gpg_sig):
    stamp_start = find_stamp_start(gpg_sig)
    if stamp_start is None:
        return None, None, None

    stamp_end = gpg_sig.find(b'\n' + ASCII_ARMOR_FOOTER)

    base64_encoded_stamp = gpg_sig[stamp_start + len(ASCII_ARMOR_HEADER):stamp_end]

    initial_msg = hash_signed_commit(git_commit, gpg_sig[0:stamp_start])
    try:
        serialized_stamp = base64.standard_b64decode(base64_encoded_stamp)

        major_version = serialized_stamp[0]
        minor_version = serialized_stamp[1]

        if major_version != 1:
            logging.error("Can't verify timestamp; major version %d not known" % major_version)
            sys.exit(1)

        logging.debug("Git timestamp is version %d.%d" % (major_version, minor_version))

        ctx = BytesDeserializationContext(serialized_stamp[2:])
        timestamp = Timestamp.deserialize(ctx, initial_msg)

        return major_version, minor_version, timestamp
    except Exception as err:
        logging.error("Bad timestamp: %r" % err)
        return None, None, None


SIG_HEADERS = {
    'sha1': (b'gpgsig ', b'gpgsig-sha256 '),
    'sha256': (b'gpgsig-sha256 ', b'gpgsig '),
}


def get_repo_object_format(repo):
    """Return the repository object format ('sha1' or 'sha256').

    Released GitPython 3.2.1 lacks Repo.object_format and supports only SHA-1;
    query git directly in that case so SHA-1 repos still work and SHA-256 repos
    fail with an actionable reinstall hint.
    """
    object_format = getattr(repo, 'object_format', None)
    if object_format is not None:
        return object_format

    object_format = repo.git.rev_parse('--show-object-format').strip()
    if object_format != 'sha1':
        raise RuntimeError(
            "Repository uses %s object format, which requires unreleased GitPython "
            "(reinstall with: pip install --force-reinstall --no-deps "
            "'GitPython @ git+https://github.com/gitpython-developers/GitPython.git"
            "@05d7e564b187494a966c684351d21d7ee4706269')" % object_format
        )
    return 'sha1'


def parse_tree_oid(git_commit, object_format='sha1'):
    """Extract and validate the tree (or tag target) hex object ID from an unsigned commit or tag."""
    if object_format not in SIG_HEADERS:
        raise ValueError("Unsupported Git object format: %r" % (object_format,))

    if git_commit.startswith(b'tree '):
        hextree_start = 5
    elif git_commit.startswith(b'object '):
        hextree_start = 7
    else:
        raise AssertionError("Don't know what to do with %r" % git_commit)

    expected_len = 40 if object_format == 'sha1' else 64
    hextree_bytes = git_commit.split(b'\n', 1)[0][hextree_start:]
    if len(hextree_bytes) != expected_len or any(c not in b'0123456789abcdef' for c in hextree_bytes):
        raise ValueError("Invalid %s object ID in git object: %r" % (object_format, hextree_bytes))
    return hextree_bytes.decode('ascii')


def extract_sig_from_git_commit(signed_git_commit, object_format='sha1'):
    """Extract signature (if any) from a signed git commit

    Returns (unsigned_git_commit, gpg_sig)
    """
    if object_format not in SIG_HEADERS:
        raise ValueError("Unsupported Git object format: %r" % (object_format,))

    sig_prefix, foreign_prefix = SIG_HEADERS[object_format]
    header_bytes, sep, body_bytes = signed_git_commit.partition(b'\n\n')
    unsigned_headers = []
    gpg_sig = []

    in_sig = False
    found_sig = False
    for line in header_bytes.split(b'\n'):
        if in_sig:
            if line.startswith(b' '):
                gpg_sig.append(line[1:])
                continue
            in_sig = False

        if line.startswith(foreign_prefix):
            raise ValueError("Commit carries foreign signature header %r for %s repository"
                             % (foreign_prefix.strip(), object_format))
        if line.startswith(sig_prefix):
            if found_sig:
                raise ValueError("Commit carries duplicate %r signature headers"
                                 % (sig_prefix.strip(),))
            found_sig = True
            in_sig = True
            gpg_sig.append(line[len(sig_prefix):])
        else:
            unsigned_headers.append(line)

    unsigned_git_commit = b'\n'.join(unsigned_headers) + sep + body_bytes
    if not found_sig:
        return unsigned_git_commit, b''
    return unsigned_git_commit, b'\n'.join(gpg_sig) + b'\n'
