# Installs pfSense CE from the serial memstick image onto /o/disk.qcow2 by driving the installer on the serial console.
# Usage (inside the QEMU container): python3 install.py MEMSTICK.img   -- the installer is a curses UI: UFS, entire disk.
import pexpect, sys, time

memstick = sys.argv[1]
c = pexpect.spawn('qemu-system-x86_64', [
    '-machine', 'q35,accel=tcg', '-cpu', 'qemu64', '-smp', '4', '-m', '2048', '-nographic',
    '-drive', 'file=/o/disk.qcow2,format=qcow2,if=virtio',
    '-drive', f'file={memstick},format=raw,if=ide,snapshot=on', '-boot', 'order=dc',
    '-netdev', 'user,id=n0', '-device', 'e1000,netdev=n0',
], encoding='utf-8', timeout=1200)
c.logfile_read = open('/o/install.log', 'w')

def step(pattern, keys, pause=2):
    c.expect(pattern)
    time.sleep(pause)
    c.send(keys)

step('Console type', '\r')                  # vt100
step('Accept', '\r', 4)                     # copyright notice
step('Welcome to pfSense', '\r', 4)         # Install
step('Partitioning', '\x1bOB', 4)           # vt100 "down": Auto (ZFS) -> Auto (UFS) (it needs less RAM)
c.send('\r')
step('Entire Disk', '\r', 4)
step('Partition Table', '\r', 4)            # default scheme
c.expect('Partition Editor')
time.sleep(5)
for _ in range(6):                          # list -> Create, Delete, Modify, Revert, Auto, Finish
    c.send('\t'); time.sleep(1)
c.send('\r')
step('Confirmation', '\r', 4)               # Commit
step('Installation of pfSense complete', '\r', 4)   # Reboot
time.sleep(40)                              # let the guest sync and shut down, then quit QEMU cleanly (a kill corrupts the boot)
c.send('\x01c'); time.sleep(2); c.send('quit\r')
c.expect(pexpect.EOF)
