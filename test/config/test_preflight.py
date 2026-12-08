"""Exercise the real CLI and service startup with network/procd/sysctl effects stubbed."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import unittest


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.hy=Path(os.environ['LC_TUNNEL_HY1']).resolve()
        self.reality=Path(os.environ['LC_TUNNEL_HY0']).resolve()
        self.assertIn('hysteria',subprocess.check_output([self.hy,'--planes'],text=True))
        self.assertNotIn('hysteria',subprocess.check_output([self.reality,'--planes'],text=True))
        directory=tempfile.TemporaryDirectory(); self.addCleanup(directory.cleanup)
        self.root=Path(directory.name)
        shutil.copyfile('package/files/fingerprint.fpt',self.root/'fingerprint.fpt')
        (self.root/'uuid').write_text('00000000-0000-4000-8000-000000000001\n')
        (self.root/'auth').write_text('fixture-auth\n')
        for name in ('uuid','auth'): (self.root/name).chmod(0o600)
        self.port=socket.socket(socket.AF_INET6,socket.SOCK_STREAM)
        self.port.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0)
        self.port.bind(('::',0)); self.port.listen()
        self.addCleanup(self.port.close)

    def args(self,hy=False):
        if hy:
            return ['-H','offline.invalid','443','config.test','@'+str(self.root/'auth'),'-',
                    str(self.port.getsockname()[1]),'-p','-','--check-config']
        return [str(self.root/'fingerprint.fpt'),'offline.invalid','443','config.test','00'*32,
                '0123abcd','@'+str(self.root/'uuid'),str(self.port.getsockname()[1]),'-w','4','--check-config']

    def cli(self,args,code=0,binary=None,env=None):
        value=subprocess.run([binary or self.hy,*args],capture_output=True,text=True,timeout=5,env=env)
        self.assertEqual(value.returncode,code,value.stdout+value.stderr)
        return value

    def test_reality_check_needs_no_listener_privilege_or_node(self):
        self.cli(self.args(),binary=self.reality)

    def test_hysteria_check_needs_no_listener_or_node(self):
        self.cli(self.args(hy=True))

    def test_hysteria_tls_file_requires_a_complete_pair_and_no_literal_pin(self):
        profile=self.root/'hysteria-tls'
        profile.write_text('config.test ' + 'a'*64 + '\n')
        profile.chmod(0o600)
        args=self.args(hy=True)
        args[3]='@'+str(profile)
        self.cli(args,2)
        del args[7:9]
        self.cli(args)
        profile.write_text('config.test\n' + 'a'*64 + '\n')
        self.cli(args,2)

    def test_missing_plane_is_refused(self):
        self.cli(self.args(hy=True),2,self.reality)

    def test_invalid_udp_target_is_refused_without_forking(self):
        self.cli(self.args()+['-u','19600@invalid:'],2)

    def test_vless_packet_encoding_is_checked_before_listening(self):
        args = self.args() + ['-u', '19600@127.0.0.1:5353']
        self.cli(args + ['-e', 'plain'])
        self.cli(args + ['-e', 'xudp', '-f', 'xtls-rprx-vision'])
        for options in (['-e', 'packetaddr'], ['-e'], ['-e', 'plain', '-e', 'xudp'],
                        ['-e', 'plain', '-f', 'xtls-rprx-vision']):
            with self.subTest(options=options):
                self.cli(args + options, 2)
        self.cli(self.args(hy=True) + ['-e', 'xudp'], 2)

    def test_xhttp_requires_a_supported_path_and_tcp_without_vision(self):
        option = ['--xhttp-path', '/fixture']
        self.cli(self.args() + option, binary=self.reality)
        for options in (['--xhttp-path', 'relative'], ['--xhttp-path', '/x?query=1'],
                        ['--xhttp-path', '/%61'], option + option, option + ['-u', '19600'],
                        option + ['-f', 'xtls-rprx-vision'], option + ['-e', 'xudp'],
                        option + ['-P', '1']):
            with self.subTest(options=options):
                self.cli(self.args() + options, 2, self.reality)
        self.cli(self.args(hy=True) + option, 2)

    def test_xhttp_authority_size_is_validated_for_both_sni_sources(self):
        name = '.'.join(['a' * 63] * 3 + ['b' * 61])
        source = self.root / 'sni'
        source.touch(mode=0o600)
        args = self.args() + ['--xhttp-path', '/' + 'p' * 124]
        for value, expected in ((name, 0), (name + 'b', 2)):
            with self.subTest(size=len(value)):
                args[3] = value
                self.cli(args, expected, self.reality)
                source.write_text(value + '\n')
                args[3] = '@' + str(source)
                self.cli(args, expected, self.reality)

    def test_invalid_fixed_target_is_refused(self):
        self.cli(self.args()+['-t','[::1]:bad'],2)

    def test_broken_fingerprint_is_refused(self):
        (self.root/'fingerprint.fpt').write_bytes(b'broken')
        self.cli(self.args(),2)

    def test_special_fingerprint_files_are_refused_without_blocking(self):
        table=self.root/'fingerprint.fpt'
        table.unlink()
        os.mkfifo(table,0o600)
        self.cli(self.args(),2)
        writer=os.open(table,os.O_RDWR|os.O_NONBLOCK)
        try:
            self.cli(self.args(),2)
        finally:
            os.close(writer)
        table.rename(self.root/'fifo')
        table.symlink_to(self.root/'fifo')
        self.cli(self.args(),2)
        table.unlink(); table.symlink_to('/dev/zero')
        self.cli(self.args(),2)
        table.unlink(); table.mkdir()
        self.cli(self.args(),2)

    def test_service_fingerprint_fifo_is_refused_before_effects(self):
        (self.root/'fingerprint.fpt').unlink()
        os.mkfifo(self.root/'fingerprint.fpt',0o600)
        self.service(1)

    def test_public_fingerprint_regular_symlink_remains_supported(self):
        table=self.root/'fingerprint.fpt'
        table.rename(self.root/'regular.fpt')
        table.symlink_to(self.root/'regular.fpt')
        self.cli(self.args(),binary=self.reality)

    def test_read_error_after_valid_fingerprint_prefix_is_refused(self):
        # The read returns the complete valid table, then EIO instead of EOF.
        # A parser alone cannot distinguish this failure from successful input.
        source=self.root/'io-error.c'
        source.write_text('''#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
struct input { int fd; };
static ssize_t broken_read(void *arg, char *buf, size_t len) {
    struct input *c=arg;
    ssize_t n=read(c->fd,buf,len);
    if (n==0) { errno=EIO; return -1; }
    return n;
}
static int end_read(void *arg) {
    struct input *c=arg; int result=close(c->fd); free(c); return result;
}
FILE *fdopen(int fd, const char *mode) {
    struct input *c=malloc(sizeof *c);
    if (!c) return NULL;
    c->fd=fd;
    cookie_io_functions_t ops={ .read=broken_read, .close=end_read };
    FILE *f=fopencookie(c,mode,ops);
    if (!f) free(c);
    return f;
}
''')
        library=self.root/'io-error.so'
        subprocess.run(['cc','-shared','-fPIC',str(source),'-o',str(library)],check=True,capture_output=True)
        self.cli(self.args(),2,binary=self.reality,env=dict(os.environ,LD_PRELOAD=str(library)))

    def test_uuid_fifo_does_not_block_validation(self):
        (self.root/'uuid').unlink()
        os.mkfifo(self.root/'uuid',0o600)
        self.cli(self.args(),2)

    def test_auth_fifo_does_not_block_validation(self):
        (self.root/'auth').unlink()
        os.mkfifo(self.root/'auth',0o600)
        self.cli(self.args(hy=True),2)

    def service(self,expected,plane='reality',binary=None,clients='',enabled='1',active=True,sni='config.test',sni_file='',
                packet_encoding='',xhttp_path='',flow='xtls-rprx-vision',udp_port='',pin='-'):
        script='''
. ./package/files/lite-client.init
PROG=$TEST_BINARY
STATE=$TEST_ROOT
EVENTS=$TEST_ROOT/native-events
CONF=$TEST_ROOT/config
PRESERVED="$STATE/uuid $STATE/auth $STATE/obfs"
procd_lock() { :; }
config_load() { :; }
config_get_bool() { case "$TEST_ENABLED" in 1|yes|true|on) eval "$1=1";; *) eval "$1=0";; esac; }
config_get() {
    local value
    case "$3" in
    enabled) value=$TEST_ENABLED;; plane) value=$TEST_PLANE;; node) value=offline.invalid;;
    sni) value=$TEST_SNI;; sni_file) value=$TEST_SNI_FILE;; public_key) value=$(printf '%064d' 0);;
    short_id) value=0123abcd;; workers) value=1;; pin) value=$TEST_PIN;;
    clients) value=$TEST_CLIENTS;; packet_encoding) value=$TEST_PACKET_ENCODING;;
    xhttp_path) value=$TEST_XHTTP_PATH;; flow) value=$TEST_FLOW;; udp_port) value=$TEST_UDP_PORT;;
    *) value=${4-};;
    esac
    eval "$1=\\$value"
}
logger() { printf '%s\\n' "$*" >> "$TEST_ROOT/log"; }
lc_rules_down() { echo cleanup >> "$TEST_ROOT/effects"; }
lc_tune_tcp() { echo tune >> "$TEST_ROOT/effects"; }
procd_open_instance() { echo open >> "$TEST_ROOT/effects"; }
procd_set_param() {
    if [ "$1" = command ]; then shift; printf '%s\\n' "$@" > "$TEST_ROOT/command"; fi
    if [ "$1" = file ]; then shift; printf '%s\\n' "$@" > "$TEST_ROOT/watched"; fi
}
procd_close_instance() { echo close >> "$TEST_ROOT/effects"; }
lc_rules_up() { echo rules >> "$TEST_ROOT/effects"; printf '%s\\n' "$@" > "$TEST_ROOT/rules-args"; }
start_service
'''
        script=script.replace('. ./package/files/lite-client.init', '. "$TEST_INIT"')
        env=dict(os.environ,TEST_BINARY=str(binary or self.hy),TEST_ROOT=str(self.root),TEST_PLANE=plane,
                 TEST_CLIENTS=clients,TEST_ENABLED=enabled,TEST_SNI=sni,TEST_SNI_FILE=sni_file,TEST_PIN=pin,
                 TEST_PACKET_ENCODING=packet_encoding,TEST_XHTTP_PATH=xhttp_path,TEST_FLOW=flow,TEST_UDP_PORT=udp_port,
                 TEST_INIT=str(Path(os.environ.get('LC_INIT','package/files/lite-client.init')).resolve()))
        value=subprocess.run(['sh','-c',script],env=env,capture_output=True,text=True,timeout=5)
        self.assertEqual(value.returncode,expected,value.stdout+value.stderr)
        effects=self.root/'effects'
        if expected:
            self.assertFalse(effects.exists(), 'invalid config must leave previous interception in place')
        elif not active:
            self.assertEqual(effects.read_text().splitlines(),['cleanup'])
        else:
            self.assertEqual(effects.read_text().splitlines(),['rules','tune','open','close'])
            command=(self.root/'command').read_text().splitlines()
            self.assertEqual(command[0],str(binary or self.hy))
            self.assertNotIn('--check-config',command,'procd must run the tunnel, not its validator')
            self.assertIn('@'+str(self.root/('auth' if plane=='hysteria' else 'uuid')),command)
            if packet_encoding:
                self.assertEqual(command[command.index('-e') + 1], packet_encoding)
            if xhttp_path:
                self.assertEqual(command[command.index('--xhttp-path') + 1], xhttp_path)
                self.assertNotIn('-u', command)
                self.assertEqual((self.root/'rules-args').read_text().splitlines()[-2:], ['', '1'])
            self.assertEqual((self.root/'watched').read_text().splitlines(),
                             [str(self.root/'config'),str(binary or self.hy),str(self.root/'fingerprint.fpt')])
        log=(self.root/'log').read_text() if (self.root/'log').exists() else ''
        self.assertNotIn('fixture-auth',log,'credential contents must not reach syslog')

    def test_service_valid_reality(self):
        self.service(0)

    def test_service_passes_vless_packet_encoding_to_procd(self):
        self.service(0,packet_encoding='xudp')

    def test_service_rejects_vless_packet_encoding_on_hysteria(self):
        self.service(1,plane='hysteria',packet_encoding='xudp')

    def test_service_xhttp_starts_with_a_guard_for_the_selected_clients(self):
        self.service(0,clients='192.0.2.7',flow='none',xhttp_path='/fixture',binary=self.reality)

    def test_service_xhttp_rejects_missing_client_scope(self):
        self.service(1,clients='  ',flow='none',xhttp_path='/fixture')

    def test_service_xhttp_rejects_a_udp_listener(self):
        self.service(1,clients='192.0.2.7',flow='none',xhttp_path='/fixture',udp_port='19100')

    def test_service_xhttp_rejects_vision(self):
        self.service(1,clients='192.0.2.7',xhttp_path='/fixture')

    def test_service_file_backed_sni_is_not_watched_for_process_restart(self):
        source=self.root/'sni'; source.write_text('config.test\n'); source.chmod(0o600)
        self.service(0,sni='',sni_file=str(source))
        self.assertIn('@'+str(source),(self.root/'command').read_text().splitlines())
        self.assertNotIn(str(source),(self.root/'watched').read_text().splitlines())

    def test_service_refuses_two_sni_sources(self):
        self.service(1,sni_file=str(self.root/'sni'))

    def test_service_refuses_an_older_binary_before_interception(self):
        old=self.root/'old-binary'
        old.write_text('#!/bin/sh\nexit 0\n'); old.chmod(0o700)
        self.service(1,binary=old,sni='',sni_file=str(self.root/'sni'))

    def test_service_refuses_literal_pin_with_a_hysteria_tls_file(self):
        self.service(1,'hysteria',sni='',sni_file=str(self.root/'sni'))

    def test_service_passes_hysteria_tls_file_to_procd_without_watching_it(self):
        profile=self.root/'hysteria-tls'
        profile.write_text('config.test ' + 'a'*64 + '\n')
        profile.chmod(0o600)
        self.service(0,'hysteria',sni='',sni_file=str(profile),pin='')
        command=(self.root/'command').read_text().splitlines()
        self.assertIn('@'+str(profile),command)
        self.assertNotIn('-p',command)
        self.assertNotIn(str(profile),(self.root/'watched').read_text().splitlines())

    def test_service_valid_hysteria(self):
        self.service(0,'hysteria')

    def test_service_disabled(self):
        self.service(0,enabled='0',active=False)

    def test_service_invalid_enabled_value(self):
        self.service(1,enabled='typo',active=False)

    def test_service_valid_clients(self):
        self.service(0,clients='192.0.2.7 198.51.100.0/24')

    def test_service_ipv6_client_is_refused_before_effects(self):
        self.service(1,clients='2001:db8::7')

    def test_service_bad_client_prefix_is_refused_before_effects(self):
        self.service(1,clients='192.0.2.7 198.51.100.0/33')

    def test_service_bad_client_address_is_refused_before_effects(self):
        self.service(1,clients='192.0.2.999')

    def test_service_trailing_dot_client_is_refused_before_effects(self):
        self.service(1,clients='192.0.2.7.')

    def test_service_open_uuid_permissions(self):
        (self.root/'uuid').chmod(0o644)
        self.service(1)

    def test_service_bad_uuid_content(self):
        (self.root/'uuid').write_text('not-a-uuid\n')
        self.service(1)

    def test_service_uuid_symlink(self):
        (self.root/'uuid').rename(self.root/'real-uuid')
        (self.root/'uuid').symlink_to(self.root/'real-uuid')
        self.service(1)

    def test_service_open_auth_permissions(self):
        (self.root/'auth').chmod(0o644)
        self.service(1,'hysteria')

    def test_service_empty_auth(self):
        (self.root/'auth').write_text('\n')
        self.service(1,'hysteria')

    def test_service_broken_fingerprint(self):
        (self.root/'fingerprint.fpt').write_bytes(b'broken')
        self.service(1)

    def test_service_missing_plane(self):
        self.service(1,'hysteria',self.reality)


if __name__=='__main__': unittest.main()
