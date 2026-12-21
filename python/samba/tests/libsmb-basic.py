# Unix SMB/CIFS implementation.
# Copyright Volker Lendecke <vl@samba.org> 2012
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

"""Tests for samba.samba3.libsmb."""

from samba.samba3 import libsmb_samba_internal as libsmb
from samba.dcerpc import security
from samba import NTSTATUSError,ntstatus
from samba.ntstatus import NT_STATUS_DELETE_PENDING
from samba.credentials import SMB_ENCRYPTION_REQUIRED
import samba.tests.libsmb
import threading
import sys
import os
import random
import struct


class LibsmbTestCase(samba.tests.libsmb.LibsmbTests):

    class OpenClose(threading.Thread):

        def __init__(self, conn, filename, num_ops):
            threading.Thread.__init__(self)
            self.conn = conn
            self.filename = filename
            self.num_ops = num_ops
            self.exc = False

        def run(self):
            c = self.conn
            try:
                for i in range(self.num_ops):
                    f = c.create(self.filename, CreateDisposition=3,
                                 DesiredAccess=security.SEC_STD_DELETE)
                    c.delete_on_close(f, True)
                    c.close(f)
            except Exception:
                self.exc = sys.exc_info()

    def test_OpenClose(self):

        c = libsmb.Conn(
            self.server_ip,
            self.share_name("tmp"),
            self.lp,
            self.creds,
            multi_threaded=True,
            force_smb1=True)

        mythreads = []

        for i in range(3):
            t = LibsmbTestCase.OpenClose(c, "test" + str(i), 10)
            mythreads.append(t)

        for t in mythreads:
            t.start()

        for t in mythreads:
            t.join()
            if t.exc:
                raise t.exc[0](t.exc[1])

    def test_SMB3EncryptionRequired(self):
        test_dir = 'testing_%d' % random.randint(0, 0xFFFF)

        self.creds.set_smb_encryption(SMB_ENCRYPTION_REQUIRED)

        c = libsmb.Conn(self.server_ip,
                        self.share_name("tmp"),
                        self.lp,
                        self.creds)

        c.mkdir(test_dir)
        c.rmdir(test_dir)

    def test_SMB1EncryptionRequired(self):
        test_dir = 'testing_%d' % random.randint(0, 0xFFFF)

        self.creds.set_smb_encryption(SMB_ENCRYPTION_REQUIRED)

        c = libsmb.Conn(
            self.server_ip,
            self.share_name("tmp"),
            self.lp,
            self.creds,
            force_smb1=True)

        c.mkdir(test_dir)
        c.rmdir(test_dir)

    def test_RenameDstDelOnClose(self):

        dstdir = "\\dst-subdir"

        c1 = libsmb.Conn(self.server_ip,
                         self.share_name("tmp"),
                         self.lp,
                         self.creds)
        c2 = libsmb.Conn(self.server_ip,
                         self.share_name("tmp"),
                         self.lp,
                         self.creds)

        try:
            c1.deltree(dstdir)
        except:
            pass

        c1.mkdir(dstdir)
        dnum = c1.create(dstdir, DesiredAccess=security.SEC_STD_DELETE)
        c1.delete_on_close(dnum,1)
        c2.savefile("\\src.txt", b"Content")

        with self.assertRaises(NTSTATUSError) as cm:
            c2.rename("\\src.txt", dstdir + "\\dst.txt")
        if (cm.exception.args[0] != NT_STATUS_DELETE_PENDING):
            raise AssertionError("Rename must fail with DELETE_PENDING")

        c1.delete_on_close(dnum,0)
        c1.close(dnum)

        try:
            c1.deltree(dstdir)
            c1.unlink("\\src.txt")
        except:
            pass

    def test_libsmb_CreateContexts(self):
        c = libsmb.Conn(self.server_ip,
                        self.share_name("tmp"),
                        self.lp,
                        self.creds)
        cc_in = [(libsmb.SMB2_CREATE_TAG_MXAC, b'')]
        fnum,cr,cc = c.create_ex("",CreateContexts=cc_in)
        self.assertEqual(
            cr['file_attributes'] & libsmb.FILE_ATTRIBUTE_DIRECTORY,
            libsmb.FILE_ATTRIBUTE_DIRECTORY)
        self.assertEqual(cc[0][0],libsmb.SMB2_CREATE_TAG_MXAC)
        self.assertEqual(len(cc[0][1]),8)
        c.close(fnum)

    def test_libsmb_TortureCaseSensitivity(self):
        testdir = "test_libsmb_torture_case_sensitivity"
        filename = "file"
        filepath = testdir + "/" + filename

        c = libsmb.Conn(self.server_ip,
                        self.share_name("tmp"),
                        self.lp,
                        self.creds)

        try:
            c.deltree(testdir)
        except:
            pass

        c.mkdir(testdir)

        try:
            # Now check for all possible upper-/lowercase combinations:
            # - testdir/file
            # - TESTDIR/file
            # - testdir/FILE
            # - TESTDIR/FILE

            dircases = [testdir, testdir, testdir.upper(), testdir.upper()]
            filecases = [filename, filename.upper(), filename, filename.upper()]
            tcases = [{'dir':dir, 'file':file} for dir,file in zip(dircases,filecases)]

            for tcase in tcases:
                testpath = tcase['dir'] + "/" + tcase['file']

                # Create the testfile
                h = c.create(filepath,
                             DesiredAccess=security.SEC_FILE_ALL,
                             CreateDisposition=libsmb.FILE_OPEN_IF)
                c.close(h)

                # Open
                c.loadfile(testpath)

                # Search
                ls = [f['name'] for f in c.list(tcase['dir'], mask=tcase['file'])]
                self.assertIn(filename, ls, msg='When searching for "%s" not found in "%s"' % (tcase['file'], tcase['dir']))

                # Rename
                c.rename(testpath, tcase['dir'] + "/tmp")
                c.rename(tcase['dir'] + "/TMP", filepath)
                c.loadfile(testpath)

                # Delete
                c.unlink(testpath)

        finally:
            c.deltree(testdir)

    def test_rename_replace_case(self):
        """
        Regression test for bug 16261: Rename with ReplaceIfExists to a
        target differing only in case must replace the existing file,
        not create a second directory entry.
        """
        c = libsmb.Conn(self.server_ip,
                        self.share_name("tmp"),
                        self.lp,
                        self.creds)
        basedir = "test_rename_replace_case"

        try:
            c.deltree(basedir)
        except NTSTATUSError:
            pass
        c.mkdir(basedir)

        try:
            c.savefile(basedir + "\\dzdz.lnk", b"old")
            c.savefile(basedir + "\\tmpfile.tmp", b"new")

            c.rename(basedir + "\\tmpfile.tmp",
                     basedir + "\\DZDZ.lnk",
                     replace=True)

            names = [f['name'] for f in c.list(basedir)
                     if f['name'] not in (".", "..")]
            self.assertEqual(names, ["dzdz.lnk"])
            self.assertEqual(c.loadfile(basedir + "\\dzdz.lnk"), b"new")
        finally:
            c.deltree(basedir)

    def test_rename_open_case(self):
        """
        A rename of an open file to a name differing only in case must
        give the open the new name, for later renames, the normalized
        name and delete on close.
        """
        c = libsmb.Conn(self.server_ip, "tmp", self.lp, self.creds)
        basedir = "test_rename_open_case"

        def rename_open(fnum, newname):
            name = newname.encode("utf-16-le")
            blob = struct.pack("<B7xQI", 0, 0, len(name)) + name
            c.sfileinfo(fnum,
                        libsmb.SMB2_0_INFO_FILE,
                        libsmb.FSCC_FILE_RENAME_INFORMATION,
                        blob)

        def normalized_name(fnum):
            blob = c.qfileinfo(fnum,
                               libsmb.FSCC_FILE_NORMALIZED_NAME_INFORMATION)
            (n,) = struct.unpack_from("<I", blob)
            return blob[4:4 + n].decode("utf-16-le")

        try:
            c.deltree(basedir)
        except NTSTATUSError:
            pass
        c.mkdir(basedir)

        try:
            c.savefile(basedir + "\\file", b"content")
            fnum = c.create(basedir + "\\file",
                            DesiredAccess=security.SEC_STD_DELETE |
                            security.SEC_FILE_READ_ATTRIBUTE,
                            ShareAccess=libsmb.FILE_SHARE_READ |
                            libsmb.FILE_SHARE_WRITE |
                            libsmb.FILE_SHARE_DELETE,
                            CreateDisposition=libsmb.FILE_OPEN)
            try:
                rename_open(fnum, basedir + "\\FILE")
                self.assertEqual(normalized_name(fnum), basedir + "\\FILE")

                rename_open(fnum, basedir + "\\File")
                self.assertEqual(normalized_name(fnum), basedir + "\\File")

                c.delete_on_close(fnum, 1)
            finally:
                c.close(fnum)

            names = [f['name'] for f in c.list(basedir)
                     if f['name'] not in (".", "..")]
            self.assertEqual(names, [])
        finally:
            c.deltree(basedir)

    def test_rename_delete_pending(self):
        """A rejected rename must preserve the link's pending deletion."""
        c = libsmb.Conn(self.server_ip,
                        self.share_name("tmp"),
                        self.lp,
                        self.creds)
        basedir = "test_rename_delete_pending"

        def delete_pending(fnum):
            info = c.qfileinfo(fnum, libsmb.FSCC_FILE_STANDARD_INFORMATION)
            return info["delete_pending"]

        try:
            c.deltree(basedir)
        except NTSTATUSError:
            pass
        c.mkdir(basedir)

        try:
            fnum = c.create(basedir + "\\file",
                            DesiredAccess=security.SEC_STD_DELETE |
                            security.SEC_FILE_READ_ATTRIBUTE,
                            ShareAccess=libsmb.FILE_SHARE_READ |
                            libsmb.FILE_SHARE_WRITE |
                            libsmb.FILE_SHARE_DELETE,
                            CreateDisposition=libsmb.FILE_CREATE)
            try:
                c.delete_on_close(fnum, 1)
                self.assertTrue(delete_pending(fnum))

                name = (basedir + "\\renamed").encode("utf-16-le")
                blob = struct.pack("<B7xQI", 0, 0, len(name)) + name
                with self.assertRaises(NTSTATUSError) as cm:
                    c.sfileinfo(fnum,
                                libsmb.SMB2_0_INFO_FILE,
                                libsmb.FSCC_FILE_RENAME_INFORMATION,
                                blob)
                self.assertEqual(cm.exception.args[0],
                                 ntstatus.NT_STATUS_ACCESS_DENIED)
                self.assertTrue(delete_pending(fnum))

                names = [f['name'] for f in c.list(basedir)
                         if f['name'] not in (".", "..")]
                self.assertEqual(names, ["file"])
            finally:
                c.close(fnum)

            names = [f['name'] for f in c.list(basedir)
                     if f['name'] not in (".", "..")]
            self.assertEqual(names, [])
        finally:
            c.deltree(basedir)

    def test_libsmb_TortureDirCaseSensitive(self):
        c = libsmb.Conn(self.server_ip,
                        self.share_name("lowercase"),
                        self.lp,
                        self.creds)
        c.mkdir("subdir")
        c.mkdir("subdir/b")
        ret = c.chkpath("SubDir/b")
        c.rmdir("subdir/b")
        c.rmdir("subdir")
        self.assertTrue(ret)

    def test_libsmb_shadow_depot(self):
        c = libsmb.Conn(self.server_ip,
                        self.share_name("shadow_depot"),
                        self.lp,
                        self.creds)
        try:
            fnum = self.assertNoNTSTATUSError(
                c.create, "x:y", CreateDisposition=libsmb.FILE_CREATE)
            self.assertNoNTSTATUSError(c.close, fnum)
        finally:
            # "c" might have crashed, get a new connection
            c1 = libsmb.Conn(self.server_ip,
                             self.share_name("shadow_depot"),
                             self.lp,
                             self.creds)
            c1.unlink("x")
            c1 = None

    def test_gencache_pollution_bz15481(self):
        c = libsmb.Conn(self.server_ip,
                        self.share_name("tmp"),
                        self.lp,
                        self.creds)
        fh = c.create("file",
                      DesiredAccess=security.SEC_STD_DELETE,
                      CreateDisposition=libsmb.FILE_CREATE)

        # prime the gencache File->file
        fh_upper = c.create("File",
                            DesiredAccess=security.SEC_FILE_READ_ATTRIBUTE,
                            CreateDisposition=libsmb.FILE_OPEN)
        c.close(fh_upper)

        c.delete_on_close(fh, 1)
        c.close(fh)

        fh = c.create("File",
                      DesiredAccess=security.SEC_STD_DELETE,
                      CreateDisposition=libsmb.FILE_CREATE)

        directory = c.list("\\", "File")

        c.delete_on_close(fh, 1)
        c.close(fh)

        # Without the bugfix for 15481 we get 'file' not 'File'
        self.assertEqual(directory[0]['name'], 'File')

    def test_stream_close_with_full_information(self):
        c = libsmb.Conn(self.server_ip,
                        self.share_name("streams_xattr"),
                        self.lp,
                        self.creds)

        try:
            c.deltree("teststreams")
        except:
            pass

        c.mkdir("teststreams")
        fh = c.create("teststreams\\stream_full_close_info.txt:Stream",
                      DesiredAccess=security.SEC_STD_DELETE,
                      CreateDisposition=libsmb.FILE_CREATE)
        c.delete_on_close(fh, 1)

        self.assertNoNTSTATUSError(
            c.close, fh, libsmb.SMB2_CLOSE_FLAGS_FULL_INFORMATION)

        c.deltree("teststreams")

    def stream_attr_setup(self, name):
        # SMB2_SHARE to run against Windows
        share = samba.tests.env_get_var_value(
            "SMB2_SHARE", allow_missing=True)
        if not share:
            share = self.share_name("streams_xattr")
        c = libsmb.Conn(self.server_ip, share, self.lp, self.creds)
        self.clean_file(c, name)
        self.addCleanup(self.clean_file, c, name)

        # Create the stream first, creating it sets ARCHIVE
        fh = c.create(name + ":s",
                      DesiredAccess=security.SEC_FILE_WRITE_DATA,
                      CreateDisposition=libsmb.FILE_CREATE)
        c.close(fh)

        fh = c.create(name,
                      DesiredAccess=security.SEC_FILE_WRITE_ATTRIBUTE)
        c.sfileinfo(fh,
                    libsmb.SMB2_0_INFO_FILE,
                    libsmb.FSCC_FILE_BASIC_INFORMATION,
                    libsmb.basic_info_pack(0))
        c.close(fh)

        sh = c.create(name + ":s",
                      DesiredAccess=(security.SEC_FILE_WRITE_DATA |
                                     security.SEC_FILE_WRITE_ATTRIBUTE))
        self.addCleanup(c.close, sh)

        return (c, sh)

    def base_file_attributes(self, c, name):
        (fh, cr, _) = c.create_ex(
            name,
            DesiredAccess=security.SEC_FILE_READ_ATTRIBUTE,
            ShareAccess=(libsmb.FILE_SHARE_READ |
                         libsmb.FILE_SHARE_WRITE |
                         libsmb.FILE_SHARE_DELETE))
        c.close(fh)
        return cr['file_attributes'] & (libsmb.FILE_ATTRIBUTE_HIDDEN |
                                        libsmb.FILE_ATTRIBUTE_ARCHIVE)

    def test_stream_write_then_clear_attributes(self):
        """Clearing ARCHIVE after a stream write clears it on the base"""
        name = "stream_write_clear_attr.txt"
        (c, sh) = self.stream_attr_setup(name)

        # Samba sets ARCHIVE on the base file right away, Windows
        # doesn't while the handle is open
        c.write(sh, b"x", 0)

        self.assertNoNTSTATUSError(
            c.sfileinfo,
            sh,
            libsmb.SMB2_0_INFO_FILE,
            libsmb.FSCC_FILE_BASIC_INFORMATION,
            libsmb.basic_info_pack(0))
        self.assertEqual(self.base_file_attributes(c, name), 0)

    def test_stream_set_write_set_attributes(self):
        """Setting attributes before and after a stream write"""
        name = "stream_set_write_set_attr.txt"
        (c, sh) = self.stream_attr_setup(name)
        hidden = libsmb.basic_info_pack(libsmb.FILE_ATTRIBUTE_HIDDEN)

        self.assertNoNTSTATUSError(
            c.sfileinfo,
            sh,
            libsmb.SMB2_0_INFO_FILE,
            libsmb.FSCC_FILE_BASIC_INFORMATION,
            hidden)

        # Samba adds ARCHIVE on the base file right away, Windows
        # doesn't while the handle is open
        c.write(sh, b"x", 0)

        self.assertNoNTSTATUSError(
            c.sfileinfo,
            sh,
            libsmb.SMB2_0_INFO_FILE,
            libsmb.FSCC_FILE_BASIC_INFORMATION,
            hidden)
        self.assertEqual(self.base_file_attributes(c, name),
                         libsmb.FILE_ATTRIBUTE_HIDDEN)

    ALLOCATION_SIZE = 4096

    def allocation_conn(self, share, name, smb1=False):
        c = libsmb.Conn(self.server_ip,
                        self.share_name(share),
                        self.lp,
                        self.creds,
                        force_smb1=smb1)
        base = name.split(":")[0]
        self.clean_file(c, base)
        self.addCleanup(self.clean_file, c, base)
        return c

    def assertAllocated(self, c, fh):
        info = c.qfileinfo(fh, libsmb.FSCC_FILE_STANDARD_INFORMATION)
        self.assertGreaterEqual(info['allocation_size'],
                                self.ALLOCATION_SIZE)
        self.assertEqual(info['end_of_file'], 0)

    def create_with_allocation(self, share, name):
        """Create a file or stream with an AllocationSize"""
        c = self.allocation_conn(share, name)

        # The AllocationSize create context is a single 8-byte
        # size, not worth a pylibsmb wrapper
        alsi = struct.pack("<Q", self.ALLOCATION_SIZE)

        (fh, cr, _) = self.assertNoNTSTATUSError(
            c.create_ex,
            name,
            DesiredAccess=(security.SEC_FILE_WRITE_DATA |
                           security.SEC_FILE_READ_ATTRIBUTE),
            CreateDisposition=libsmb.FILE_CREATE,
            CreateContexts=[(libsmb.SMB2_CREATE_TAG_ALSI, alsi)])
        self.addCleanup(c.close, fh)

        self.assertGreaterEqual(cr['allocation_size'], self.ALLOCATION_SIZE)
        self.assertEqual(cr['end_of_file'], 0)
        self.assertAllocated(c, fh)

    def set_allocation(self, share, name, smb1=False):
        """Set FILE_ALLOCATION_INFORMATION on a file or stream

        This must succeed and leave the end of file alone. Whether the
        reported allocation size grows is up to the caller to check,
        it can depend on the file system.
        """
        c = self.allocation_conn(share, name, smb1)

        fh = c.create(name,
                      DesiredAccess=(security.SEC_FILE_WRITE_DATA |
                                     security.SEC_FILE_READ_ATTRIBUTE),
                      CreateDisposition=libsmb.FILE_CREATE)
        self.addCleanup(c.close, fh)

        # FILE_ALLOCATION_INFORMATION is a single 8-byte size, not
        # worth a pylibsmb wrapper
        self.assertNoNTSTATUSError(
            c.sfileinfo,
            fh,
            libsmb.SMB2_0_INFO_FILE,
            libsmb.FSCC_FILE_ALLOCATION_INFORMATION,
            struct.pack("<Q", self.ALLOCATION_SIZE))

        info = c.qfileinfo(fh, libsmb.FSCC_FILE_STANDARD_INFORMATION)
        self.assertEqual(info['end_of_file'], 0)
        return (c, fh)

    def test_create_allocation_file(self):
        self.create_with_allocation("streams_xattr", "create_alloc_f.txt")

    def test_create_allocation_stream(self):
        self.create_with_allocation("streams_xattr", "create_alloc_s.txt:s")

    def test_create_allocation_file_strict(self):
        self.create_with_allocation("streams_xattr_strict_allocate",
                                    "create_alloc_fs.txt")

    def test_create_allocation_stream_strict(self):
        self.create_with_allocation("streams_xattr_strict_allocate",
                                    "create_alloc_ss.txt:s")

    def test_set_allocation_file(self):
        self.set_allocation("streams_xattr", "set_alloc_f.txt")

    def test_set_allocation_stream(self):
        self.set_allocation("streams_xattr", "set_alloc_s.txt:s")

    def test_set_allocation_file_strict(self):
        self.set_allocation("streams_xattr_strict_allocate",
                            "set_alloc_fs.txt")

    def test_set_allocation_stream_strict(self):
        self.set_allocation("streams_xattr_strict_allocate",
                            "set_alloc_ss.txt:s")

    def test_set_allocation_file_smb1(self):
        self.set_allocation("streams_xattr", "set_alloc_f1.txt", smb1=True)

    def test_set_allocation_stream_smb1(self):
        self.set_allocation("streams_xattr", "set_alloc_s1.txt:s", smb1=True)

    def test_set_allocation_file_strict_smb1(self):
        self.set_allocation("streams_xattr_strict_allocate",
                            "set_alloc_fs1.txt",
                            smb1=True)

    def test_set_allocation_stream_strict_smb1(self):
        self.set_allocation("streams_xattr_strict_allocate",
                            "set_alloc_ss1.txt:s",
                            smb1=True)

    # The reported allocation size is tested separately from the success
    # of the request, so that the knownfail for the former does not hide
    # failures of the latter. There is no such test for a file with
    # strict allocate: if the file system does not support fallocate()
    # with KEEP_SIZE, smbd returns success without allocating anything.

    def test_set_allocation_file_reported(self):
        (c, fh) = self.set_allocation("streams_xattr", "set_alloc_rf.txt")
        self.assertAllocated(c, fh)

    def test_set_allocation_stream_reported(self):
        (c, fh) = self.set_allocation("streams_xattr", "set_alloc_rs.txt:s")
        self.assertAllocated(c, fh)

    def test_set_allocation_stream_strict_reported(self):
        (c, fh) = self.set_allocation("streams_xattr_strict_allocate",
                                      "set_alloc_rss.txt:s")
        self.assertAllocated(c, fh)

    def test_set_allocation_file_smb1_reported(self):
        (c, fh) = self.set_allocation("streams_xattr",
                                      "set_alloc_rf1.txt",
                                      smb1=True)
        self.assertAllocated(c, fh)

    def test_set_allocation_stream_smb1_reported(self):
        (c, fh) = self.set_allocation("streams_xattr",
                                      "set_alloc_rs1.txt:s",
                                      smb1=True)
        self.assertAllocated(c, fh)

    def test_set_allocation_stream_strict_smb1_reported(self):
        (c, fh) = self.set_allocation("streams_xattr_strict_allocate",
                                      "set_alloc_rss1.txt:s",
                                      smb1=True)
        self.assertAllocated(c, fh)

    def assertSameFsSize(self, c, fh, sh):
        """A stream handle reports the file system of its base file"""
        for level in [libsmb.FSCC_FS_SIZE_INFORMATION,
                      libsmb.FSCC_FS_FULL_SIZE_INFORMATION]:
            base = self.assertNoNTSTATUSError(c.qfsinfo, fh, level)
            stream = self.assertNoNTSTATUSError(c.qfsinfo, sh, level)
            for field in ['total_allocation_units',
                          'sectors_per_allocation_unit',
                          'bytes_per_sector']:
                self.assertEqual(stream[field], base[field],
                                 "level %d, %s" % (level, field))

    def test_qfsinfo_stream(self):
        """FileFsSizeInformation on a streams_xattr stream handle"""
        name = "qfsinfo_stream.txt"
        c = self.allocation_conn("streams_xattr", name)

        sh = c.create(name + ":s",
                      DesiredAccess=security.SEC_FILE_WRITE_DATA,
                      CreateDisposition=libsmb.FILE_CREATE)
        self.addCleanup(c.close, sh)
        fh = c.create(name, DesiredAccess=security.SEC_FILE_READ_ATTRIBUTE)
        self.addCleanup(c.close, fh)

        self.assertSameFsSize(c, fh, sh)

    def test_qfsinfo_fruit_streams(self):
        """FileFsSizeInformation on vfs_fruit netatalk stream handles"""
        name = "qfsinfo_fruit.txt"
        c = self.allocation_conn("vfs_fruit", name)

        fh = c.create(name,
                      DesiredAccess=security.SEC_FILE_READ_ATTRIBUTE,
                      CreateDisposition=libsmb.FILE_CREATE)
        self.addCleanup(c.close, fh)
        self.create_appledouble(c, name)

        for stream in [libsmb.AFPINFO_STREAM_NAME,
                       libsmb.AFPRESOURCE_STREAM_NAME]:
            sh = c.create(name + stream,
                          DesiredAccess=security.SEC_FILE_READ_DATA)
            self.addCleanup(c.close, sh)
            self.assertSameFsSize(c, fh, sh)

    def test_fruit_rename_long_to_short_name(self):
        """
        Test renaming a long src name to a short one where the
        long name pushes the ._ sidecar file over the ENAMETOOLONG
        error. This can only happen when there is no ._ sidecar, but
        the rename syscall will still return ENAMETOOLONG. Handle that
        properly for the src filename to allow the base rename.
        """
        c = libsmb.Conn(self.server_ip,
                        self.share_name("vfs_fruit"),
                        self.lp,
                        self.creds)

        srcname = "s" * 254
        dstname = "d" * 10

        self.clean_file(c, srcname)
        self.clean_file(c, dstname)

        try:
            fnum = c.create(srcname,
                             DesiredAccess=security.SEC_FILE_ALL,
                             CreateDisposition=libsmb.FILE_CREATE)
            c.close(fnum)

            c.rename(srcname, dstname)

            ls = [f['name'] for f in c.list("\\")]
            self.assertNotIn(srcname, ls)
            self.assertIn(dstname, ls)
        finally:
            self.clean_file(c, srcname)
            self.clean_file(c, dstname)

    def create_appledouble(self, c, filename):
        """Make vfs_fruit create a real "._<filename>" AppleDouble
        file for filename on disk.
        """
        finder_info = b'\x00' * 31 + b'\x01'
        c.savefile(filename + libsmb.AFPINFO_STREAM_NAME,
                   libsmb.afpinfo_pack(finder_info))

        rsrc_fnum = c.create(filename + libsmb.AFPRESOURCE_STREAM_NAME,
                             DesiredAccess=security.SEC_FILE_ALL,
                             CreateDisposition=libsmb.FILE_OPEN_IF)
        c.write(rsrc_fnum, b'\x01' * 16, 0)
        c.close(rsrc_fnum)

    def test_fruit_rename_short_to_long_name(self):
        """
        Rename a short file with ._ sidecar file to a long file name
        driving the ._ sidecar over ENAMETOOLONG. Make sure that the
        base file rename did not happen at all.
        """
        c = libsmb.Conn(self.server_ip,
                        self.share_name("vfs_fruit"),
                        self.lp,
                        self.creds)

        srcname = "s" * 10
        dstname = "d" * 254

        self.clean_file(c, srcname)
        self.clean_file(c, dstname)

        try:
            fnum = c.create(srcname,
                             DesiredAccess=security.SEC_FILE_ALL,
                             CreateDisposition=libsmb.FILE_CREATE)
            c.close(fnum)

            # Force creation of a real "._<srcname>" AppleDouble file
            self.create_appledouble(c, srcname)

            with self.assertRaises(NTSTATUSError) as cm:
                c.rename(srcname, dstname)
            self.assertEqual(cm.exception.args[0],
                              ntstatus.NT_STATUS_OBJECT_NAME_INVALID)

            ls = [f['name'] for f in c.list("\\")]
            self.assertIn(srcname, ls)
            self.assertNotIn(dstname, ls)
        finally:
            self.clean_file(c, srcname)
            self.clean_file(c, dstname)

    def test_fruit_rename_sidecar_rolled_back_when_base_rename_fails(self):
        """
        fruit_renameat() renames the "._" sidecar before the base file.
        If the base rename then fails, the sidecar move has to be
        rolled back, otherwise the sidecar is left orphaned under the
        destination name while the base file is still under the source
        name.

        A directory at the destination makes the base rename fail with
        EISDIR in the rename() syscall, which happens only after the
        sidecar rename has already succeeded.
        """
        c = libsmb.Conn(self.server_ip,
                        self.share_name("vfs_fruit"),
                        self.lp,
                        self.creds)

        srcname = "datafile"
        dstname = "somefolder"
        src_adname = "._" + srcname
        dst_adname = "._" + dstname

        self.clean_file(c, srcname)
        self.clean_file(c, src_adname)
        self.clean_file(c, dst_adname)

        try:
            fnum = c.create(srcname,
                            DesiredAccess=security.SEC_FILE_ALL,
                            CreateDisposition=libsmb.FILE_CREATE)
            c.close(fnum)

            # Force creation of a real "._<srcname>" AppleDouble file
            self.create_appledouble(c, srcname)

            ls = [f['name'] for f in c.list("\\")]
            self.assertIn(srcname, ls)
            self.assertIn(src_adname, ls)

            # The resource fork is what lives in the "._" sidecar.
            rsrc_before = c.loadfile(srcname +
                                     libsmb.AFPRESOURCE_STREAM_NAME)
            self.assertEqual(rsrc_before, b'\x01' * 16)

            # A directory at the destination: smbd's collision check
            # passes with replace_if_exists, but the base rename()
            # syscall fails because the target is a directory.
            c.mkdir(dstname)

            with self.assertRaises(NTSTATUSError) as cm:
                c.rename(srcname, dstname, replace=True)
            self.assertEqual(cm.exception.args[0],
                             ntstatus.NT_STATUS_OBJECT_NAME_COLLISION)

            ls = [f['name'] for f in c.list("\\")]

            # The client was told the rename failed, and indeed the
            # base file did not move.
            self.assertIn(srcname, ls)

            # The sidecar must be back under the source name. Without
            # the rollback it would be sitting under dst_adname, ie
            # the metadata of "srcname" parked under the name of an
            # unrelated object.
            self.assertIn(src_adname, ls)
            self.assertNotIn(dst_adname, ls)

            # And "srcname" still has the resource fork it had before
            # the failed rename.
            rsrc_after = c.loadfile(srcname +
                                    libsmb.AFPRESOURCE_STREAM_NAME)
            self.assertEqual(rsrc_before, rsrc_after,
                             "sidecar move was not rolled back")
        finally:
            self.clean_file(c, srcname)
            self.clean_file(c, src_adname)
            self.clean_file(c, dst_adname)
            try:
                c.rmdir(dstname)
            except NTSTATUSError:
                pass

    def fruit_trailing_setup(self):
        c = libsmb.Conn(self.server_ip,
                        self.share_name("vfs_fruit"),
                        self.lp,
                        self.creds)
        testdir = "test_fruit_trailing_dot_space"

        try:
            c.deltree(testdir)
        except NTSTATUSError:
            pass
        c.mkdir(testdir)
        self.addCleanup(c.deltree, testdir)

        localdir = os.path.join(
            samba.tests.env_get_var_value("LOCAL_PATH"), testdir)
        return (c, testdir, localdir)

    def test_fruit_trailing_dot_space_create(self):
        """
        With fruit:encoding = native, a trailing dot or space is
        sent over SMB as U+F029 or U+F028, and must end up as a
        real "." or " " on disk. Only the last character gets this
        treatment.
        """
        (c, testdir, localdir) = self.fruit_trailing_setup()

        cases = [
            ("dot\uf029", "dot."),
            ("space\uf028", "space "),
            ("a\uf022b\uf029", "a:b."),
            ("mid\uf029dle", "mid\uf029dle"),
            ("mid\uf028dle", "mid\uf028dle"),
        ]

        for (wire, local) in cases:
            fnum = c.create(testdir + "\\" + wire,
                            DesiredAccess=security.SEC_FILE_ALL,
                            CreateDisposition=libsmb.FILE_CREATE)
            c.close(fnum)

        ondisk = os.listdir(localdir)
        for (wire, local) in cases:
            self.assertIn(local, ondisk)
        self.assertNotIn("mid.dle", ondisk)
        self.assertNotIn("mid dle", ondisk)

        ls = [f['name'] for f in c.list(testdir)]
        for (wire, local) in cases:
            self.assertIn(wire, ls)

        # Every path component gets its trailing character mapped
        c.mkdir(testdir + "\\dir\uf029")
        fnum = c.create(testdir + "\\dir\uf029\\file\uf028",
                        DesiredAccess=security.SEC_FILE_ALL,
                        CreateDisposition=libsmb.FILE_CREATE)
        c.close(fnum)
        self.assertTrue(
            os.path.isfile(os.path.join(localdir, "dir.", "file ")))

    def test_fruit_trailing_dot_space_list(self):
        """
        Files created locally with a trailing dot or space must be
        listed over SMB with U+F029 or U+F028 as last character, and
        be accessible under that name.
        """
        (c, testdir, localdir) = self.fruit_trailing_setup()

        cases = [
            ("dot.", "dot\uf029"),
            ("space ", "space\uf028"),
            ("dots..", "dots.\uf029"),
            ("a b.c", "a b.c"),
        ]

        for (local, wire) in cases:
            with open(os.path.join(localdir, local), "wb") as f:
                f.write(b"x")

        ls = [f['name'] for f in c.list(testdir)]
        for (local, wire) in cases:
            self.assertIn(wire, ls)
            self.assertEqual(c.loadfile(testdir + "\\" + wire), b"x")

        os.mkdir(os.path.join(localdir, "dir "))
        with open(os.path.join(localdir, "dir ", "file."), "wb") as f:
            f.write(b"y")
        ls = [f['name'] for f in c.list(testdir + "\\dir\uf028")]
        self.assertIn("file\uf029", ls)
        self.assertEqual(
            c.loadfile(testdir + "\\dir\uf028\\file\uf029"), b"y")

    def test_unique_content_epoch(self):
        """smbd caches share_mode_data and reuses it if the
        unique_content_epoch in locking.tdb did not change. Make sure a
        locking.tdb record recreated by a fresh smbd does not reuse the
        epoch another smbd has cached.
        """
        filename = "test_unique_content_epoch"
        share_all = (libsmb.FILE_SHARE_READ |
                     libsmb.FILE_SHARE_WRITE |
                     libsmb.FILE_SHARE_DELETE)

        c1 = libsmb.Conn(self.server_ip,
                         self.share_name("tmp"),
                         self.lp,
                         self.creds)
        c2 = libsmb.Conn(self.server_ip,
                         self.share_name("tmp"),
                         self.lp,
                         self.creds)

        self.clean_file(c1, filename)

        try:
            # c1 creates the file and the share mode record
            f1 = c1.create(filename,
                           DesiredAccess=security.SEC_FILE_READ_DATA,
                           ShareAccess=share_all,
                           CreateDisposition=libsmb.FILE_CREATE)

            # c2's smbd caches the share_mode_data
            f2 = c2.create(filename,
                           DesiredAccess=security.SEC_FILE_READ_DATA,
                           ShareAccess=share_all)
            c2.close(f2)

            # The last close removes the share mode record
            c1.close(f1)

            # A new connection gets a fresh smbd. It recreates the
            # share mode record, denying write access.
            c3 = libsmb.Conn(self.server_ip,
                             self.share_name("tmp"),
                             self.lp,
                             self.creds)
            f3 = c3.create(filename,
                           DesiredAccess=security.SEC_FILE_READ_DATA,
                           ShareAccess=libsmb.FILE_SHARE_READ)

            # c2's smbd must see c3's share mode
            with self.assertRaises(NTSTATUSError) as cm:
                f2 = c2.create(filename,
                               DesiredAccess=security.SEC_FILE_WRITE_DATA,
                               ShareAccess=share_all)
                c2.close(f2)
            self.assertEqual(cm.exception.args[0],
                             ntstatus.NT_STATUS_SHARING_VIOLATION)

            c3.close(f3)
        finally:
            self.clean_file(c1, filename)

if __name__ == "__main__":
    import unittest
    unittest.main()
