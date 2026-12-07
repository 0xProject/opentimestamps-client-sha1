import hashlib
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import git
from opentimestamps.core.git import GitTreeTimestamper
from opentimestamps.core.notary import PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA256, MsgValueError
from opentimestamps.core.serialize import StreamDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
import otsclient.args
from otsclient.git import (hash_signed_commit, write_ascii_armored,
                           deserialize_ascii_armored_timestamp,
                           extract_sig_from_git_commit,
                           get_repo_object_format, parse_tree_oid)

COMMIT = b'tree ' + b'0' * 40 + b'\n\nmessage\n'
COMMIT_SHA256 = b'tree ' + b'a' * 64 + b'\n\nmessage\n'
PGP_SIG_1 = b'-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n'
PGP_SIG_2 = b'-----BEGIN PGP SIGNATURE-----\n\nBBBB\n-----END PGP SIGNATURE-----\n'


def armored_stamp(git_commit, covered_sig):
    stamp = Timestamp(hash_signed_commit(git_commit, covered_sig))
    stamp.attestations.add(PendingAttestation('http://127.0.0.1:1'))
    fd = io.BytesIO()
    write_ascii_armored(stamp, fd, 1)
    return fd.getvalue()


class TestGit(unittest.TestCase):

    def test_hash_signed_commit(self):
        def hash_signed_commit_old(git_commit, gpg_sig):
            return OpSHA256()(OpSHA256()(git_commit) + OpSHA256()(gpg_sig))
        for i in range(0, 1000):
            random_git_commit = os.urandom(i)
            random_gpg_sig = os.urandom(i)
            self.assertEqual(hash_signed_commit_old(random_git_commit, random_gpg_sig),
                             hash_signed_commit(random_git_commit, random_gpg_sig))

        self.assertEqual(hash_signed_commit_old(b'', b''), hash_signed_commit(b'', b''))

        self.assertRaises(MsgValueError, hash_signed_commit_old, b'0'*4097, b'')  # old version raises
        self.assertIsNotNone(hash_signed_commit(b'0'*4097, b''))  # new version does not

        self.assertTrue(True)

    def test_deserialize_ascii_armored_timestamp(self):
        sig = PGP_SIG_1 + armored_stamp(COMMIT, PGP_SIG_1)
        major, minor, stamp = deserialize_ascii_armored_timestamp(COMMIT, sig)
        self.assertEqual((major, minor), (1, 1))
        self.assertEqual(stamp.msg, hash_signed_commit(COMMIT, PGP_SIG_1))

    def test_deserialize_rejects_signature_after_timestamp(self):
        """The timestamp must cover the only PGP signature"""
        sig = PGP_SIG_1 + armored_stamp(COMMIT, PGP_SIG_1) + PGP_SIG_2
        self.assertEqual(deserialize_ascii_armored_timestamp(COMMIT, sig), (None, None, None))

    def test_deserialize_rejects_two_signatures(self):
        sig = PGP_SIG_1 + PGP_SIG_2
        sig += armored_stamp(COMMIT, sig)
        self.assertEqual(deserialize_ascii_armored_timestamp(COMMIT, sig), (None, None, None))

    def test_deserialize_rejects_two_timestamps(self):
        stamp = armored_stamp(COMMIT, PGP_SIG_1)
        sig = PGP_SIG_1 + stamp + stamp
        self.assertEqual(deserialize_ascii_armored_timestamp(COMMIT, sig), (None, None, None))

    def test_deserialize_rejects_non_signature_prefix(self):
        sig = b'junk\n' + PGP_SIG_1
        sig += armored_stamp(COMMIT, sig)
        self.assertEqual(deserialize_ascii_armored_timestamp(COMMIT, sig), (None, None, None))

    def run_wrapper_verify(self, sig):
        """Run the wrapper as git does to verify; return the signature GnuPG got"""
        with tempfile.TemporaryDirectory() as tmpdir:
            sig_path = os.path.join(tmpdir, 'sig')
            seen_path = os.path.join(tmpdir, 'seen')
            gpg_path = os.path.join(tmpdir, 'gpg')
            with open(sig_path, 'wb') as fd:
                fd.write(sig)
            with open(gpg_path, 'w') as fd:
                fd.write('#!/bin/sh\n'
                         'for a; do sig=$last; last=$a; done\n'
                         'cat "$sig" > "$SEEN_PATH"\n'
                         'cat > /dev/null\n')
            os.chmod(gpg_path, stat.S_IRWXU)

            argv = ['ots-git-gpg-wrapper', '--no-cache', '--no-default-whitelist', '--no-bitcoin',
                    '--gpg-program', gpg_path, '--', '--status-fd=1', '--verify', sig_path, '-']
            stdin = mock.Mock(buffer=io.BytesIO(COMMIT))
            with mock.patch.object(sys, 'argv', argv), \
                    mock.patch.object(sys, 'stdin', stdin), \
                    mock.patch.dict(os.environ, {'SEEN_PATH': seen_path}):
                from otsclient.git_gpg_wrapper import main
                try:
                    main()
                except SystemExit as exp:
                    self.assertEqual(exp.code, 0)
            with open(seen_path, 'rb') as fd:
                return fd.read()

    def test_wrapper_gives_gpg_the_covered_bytes(self):
        sig = PGP_SIG_1 + armored_stamp(COMMIT, PGP_SIG_1)
        self.assertEqual(self.run_wrapper_verify(sig), PGP_SIG_1)

    def test_wrapper_without_timestamp_passes_signature_unchanged(self):
        self.assertEqual(self.run_wrapper_verify(PGP_SIG_1), PGP_SIG_1)

    def test_get_repo_object_format(self):
        self.assertEqual(get_repo_object_format(mock.Mock(object_format='sha1')), 'sha1')
        self.assertEqual(get_repo_object_format(mock.Mock(object_format='sha256')), 'sha256')

        legacy_sha1 = mock.Mock(spec=['git'])
        legacy_sha1.git.rev_parse.return_value = 'sha1\n'
        self.assertEqual(get_repo_object_format(legacy_sha1), 'sha1')

        legacy_sha256 = mock.Mock(spec=['git'])
        legacy_sha256.git.rev_parse.return_value = 'sha256\n'
        with self.assertRaisesRegex(RuntimeError, '--force-reinstall --no-deps'):
            get_repo_object_format(legacy_sha256)

    def test_parse_tree_oid(self):
        self.assertEqual(parse_tree_oid(COMMIT, 'sha1'), '0' * 40)
        self.assertEqual(parse_tree_oid(b'object ' + b'1' * 40 + b'\n', 'sha1'), '1' * 40)
        self.assertEqual(parse_tree_oid(COMMIT_SHA256, 'sha256'), 'a' * 64)
        self.assertEqual(parse_tree_oid(b'object ' + b'b' * 64 + b'\n', 'sha256'), 'b' * 64)
        self.assertRaises(ValueError, parse_tree_oid, COMMIT, 'sha256')
        self.assertRaises(ValueError, parse_tree_oid, COMMIT_SHA256, 'sha1')
        self.assertRaises(ValueError, parse_tree_oid, b'tree ' + b'g' * 64 + b'\n', 'sha256')
        self.assertRaises(ValueError, parse_tree_oid, COMMIT, 'unknown')

    def _embed_sig_header(self, unsigned_commit, header_name, sig):
        headers, body = unsigned_commit.split(b'\n\n', 1)
        sig_lines = sig.rstrip(b'\n').split(b'\n')
        formatted = [header_name + b' ' + sig_lines[0]] + [b' ' + line for line in sig_lines[1:]]
        return headers + b'\n' + b'\n'.join(formatted) + b'\n\n' + body

    def test_extract_sig_sha1_and_sha256(self):
        sig1 = PGP_SIG_1 + armored_stamp(COMMIT, PGP_SIG_1)
        signed_sha1 = self._embed_sig_header(COMMIT, b'gpgsig', sig1)
        self.assertEqual(extract_sig_from_git_commit(signed_sha1, 'sha1'), (COMMIT, sig1))

        sig256 = PGP_SIG_1 + armored_stamp(COMMIT_SHA256, PGP_SIG_1)
        signed_sha256 = self._embed_sig_header(COMMIT_SHA256, b'gpgsig-sha256', sig256)
        self.assertEqual(extract_sig_from_git_commit(signed_sha256, 'sha256'), (COMMIT_SHA256, sig256))

        # Foreign signature headers are rejected.
        self.assertRaises(ValueError, extract_sig_from_git_commit, signed_sha1, 'sha256')
        self.assertRaises(ValueError, extract_sig_from_git_commit, signed_sha256, 'sha1')

        # Unsigned commits return empty signature even if message text contains 'gpgsig '.
        unsigned = b'tree ' + b'a' * 64 + b'\n\ngpgsig not-a-header\n'
        self.assertEqual(extract_sig_from_git_commit(unsigned, 'sha256'), (unsigned, b''))

    def test_sha256_git_extract_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir = os.path.join(tmpdir, 'repo')
            env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
            env['GIT_CONFIG_NOSYSTEM'] = '1'
            env['GIT_CONFIG_GLOBAL'] = '/dev/null'
            subprocess.run(['git', 'init', '-q', '--object-format=sha256', '-b', 'main', repo_dir],
                           env=env, check=True)
            subprocess.run(['git', 'config', 'user.name', 'Test'], cwd=repo_dir, env=env, check=True)
            subprocess.run(['git', 'config', 'user.email', 'test@example.invalid'],
                           cwd=repo_dir, env=env, check=True)
            os.makedirs(os.path.join(repo_dir, 'sub'))
            blob_bytes = b'\x00\xffsha256 test payload\n'
            with open(os.path.join(repo_dir, 'sub', 'data.bin'), 'wb') as fd:
                fd.write(blob_bytes)
            subprocess.run(['git', 'add', '.'], cwd=repo_dir, env=env, check=True)
            subprocess.run(['git', 'commit', '-q', '-m', 'sha256 commit'], cwd=repo_dir, env=env, check=True)

            raw_unsigned = subprocess.run(['git', 'cat-file', 'commit', 'HEAD'],
                                          cwd=repo_dir, env=env, check=True, capture_output=True).stdout
            repo = git.Repo(repo_dir)
            tree = repo.tree(parse_tree_oid(raw_unsigned, object_format='sha256'))
            tree.path = ''
            stamper = GitTreeTimestamper(tree)

            signed_ts = Timestamp(hash_signed_commit(raw_unsigned, PGP_SIG_1))
            final_ts = signed_ts.ops.add(OpAppend(stamper.timestamp.msg)).ops.add(OpSHA256())
            final_ts.attestations.add(PendingAttestation('http://127.0.0.1:1'))

            armor_fd = io.BytesIO()
            write_ascii_armored(signed_ts, armor_fd, 1)
            full_sig = PGP_SIG_1 + armor_fd.getvalue()
            signed_commit_bytes = self._embed_sig_header(raw_unsigned, b'gpgsig-sha256', full_sig)

            signed_oid = subprocess.run(['git', 'hash-object', '-t', 'commit', '-w', '--stdin'],
                                        cwd=repo_dir, env=env, input=signed_commit_bytes,
                                        check=True, capture_output=True).stdout.decode().strip()

            out_ots = os.path.join(tmpdir, 'data.bin.ots')
            orig_cwd = os.getcwd()
            try:
                os.chdir(repo_dir)
                args = otsclient.args.parse_ots_args([
                    '--no-cache', '--no-default-whitelist',
                    'git-extract', './sub/data.bin', out_ots, signed_oid,
                ])
                args.cmd_func(args)
            finally:
                os.chdir(orig_cwd)

            with open(out_ots, 'rb') as fd:
                detached = DetachedTimestampFile.deserialize(StreamDeserializationContext(fd))
            self.assertEqual(detached.file_digest, hashlib.sha256(blob_bytes).digest())
            attestations = list(detached.timestamp.all_attestations())
            self.assertEqual(len(attestations), 1)
            self.assertEqual(attestations[0][1], PendingAttestation('http://127.0.0.1:1'))
