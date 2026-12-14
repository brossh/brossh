"""A v4-v6 SFTP peer for ssh-transport's live tests: an AsyncSSH server
(https://github.com/ronf/asyncssh) with SFTP up to the given version,
password auth (any user, password 'pw'), chrooted to ROOT.

    python asyncssh_sftp_server.py ASYNCSSH_SRC ROOT MAX_SFTP_VERSION

Prints 'PORT <n>' once listening on 127.0.0.1, then serves until killed.
"""
import asyncio
import sys

sys.path.insert(0, sys.argv[1])
import asyncssh              

ROOT, VERSION = sys.argv[2], int(sys.argv[3])


class Server(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return password == 'pw'


class Sftp(asyncssh.SFTPServer):
    def __init__(self, chan):
        super().__init__(chan, chroot=ROOT)

                                                                          
                                                                           
    def lock(self, file_obj, offset, length, flags):
        with open(ROOT + '/.locks.log', 'a') as log:
            log.write(f'lock {offset} {length} {flags:#x}\n')

    def unlock(self, file_obj, offset, length):
        with open(ROOT + '/.locks.log', 'a') as log:
            log.write(f'unlock {offset} {length}\n')


async def main():
    key = asyncssh.generate_private_key('ssh-ed25519')
    server = await asyncssh.create_server(
        Server, '127.0.0.1', 0, server_host_keys=[key],
        sftp_factory=Sftp, sftp_version=VERSION)
    print('PORT', server.sockets[0].getsockname()[1], flush=True)
    await asyncio.Event().wait()

asyncio.run(main())
