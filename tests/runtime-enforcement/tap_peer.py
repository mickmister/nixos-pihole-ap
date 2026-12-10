"""Independent Firecracker-compatible single-queue opener, not controller FD."""
import fcntl
import os
import select
import struct
import time


def open_tap(name):
    fd=os.open('/dev/net/tun',os.O_RDWR|os.O_CLOEXEC)
    fcntl.ioctl(fd,0x400454ca,struct.pack('16sH',name.encode(),0x5002))
    # Firecracker uses virtio_net_hdr_v1 (12-byte header).
    fcntl.ioctl(fd,0x400454d8,struct.pack('i',12))
    return fd


def peer_class(base):
    class Peer(base):
        def send(self,packet,mac=None,kind=0x0800,dst=None):
            # Existing packet builder constants are fixed fixture MACs.
            mac=mac or getattr(self,'mac',bytes.fromhex('020000000002'));dst=dst or bytes.fromhex('020000000001')
            os.write(self.fd,b'\0'*12+dst+mac+struct.pack('!H',kind)+packet)
        def receive(self,match,seconds=.35):
            if not hasattr(self,'pending'):self.pending=[]
            for i,p in enumerate(self.pending):
                if match(p):return self.pending.pop(i)
            end=time.monotonic()+seconds
            while time.monotonic()<end:
                if select.select([self.fd],[],[],max(0,end-time.monotonic()))[0]:
                    p=os.read(self.fd,65535)[12:]
                    if len(p)>=42 and p[12:14]==b'\x08\x06' and p[20:22]==b'\0\1':
                        # Long fault suites exceed neighbour-cache lifetime.
                        # Act as a real guest: answer host ARP, not only one
                        # startup ARP request. Otherwise positive SYNs vanish.
                        reply=p[14:20]+b'\0\2'+getattr(self,'mac',bytes.fromhex('020000000002'))+p[38:42]+p[22:28]+p[28:32]
                        self.send(reply,kind=0x0806,dst=p[22:28])
                    if match(p):return p
                    if len(p)>=54 and p[12:14]==b'\x08\0' and p[23]==6:
                        self.pending.append(p)
                        self.pending=self.pending[-256:]
            return None
    return Peer
