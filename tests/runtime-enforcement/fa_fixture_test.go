package server

// Compiled ONLY into a disposable copy of the pinned/patched FireActions tree.
// Uses production createMachine + real unixAttachmentClient. Registration and
// image/snapshot boundaries are injected; optional real SDK/VMM uses supplied
// kernel/rootfs. No production Go source changes or GitHub credentials.
import (
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "sync"
 "sync/atomic"
 "testing"
 "time"
 "fmt"
 "syscall"
 "unsafe"
 "net"
 "github.com/containerd/containerd"
 "github.com/containerd/containerd/mount"
 firecracker "github.com/firecracker-microvm/firecracker-go-sdk"
 gh "github.com/google/go-github/v63/github"
 "github.com/rs/zerolog"
)
type runtimeRegistrar struct{}
func(runtimeRegistrar) Register(_ context.Context,name string)(*gh.JITRunnerConfig,error){id:=int64(1);jit:="fixture-no-github";return &gh.JITRunnerConfig{Runner:&gh.Runner{ID:&id,Name:&name},EncodedJITConfig:&jit},nil}
func(runtimeRegistrar) Remove(string,int64){}
type runtimeClient struct{ attachmentController; lease *attachmentLease }
func(c *runtimeClient) Allocate(ctx context.Context,p,i string)(*attachmentLease,error){l,e:=c.attachmentController.Allocate(ctx,p,i);c.lease=l;return l,e}
func TestRuntimeExternalControllerPool(t *testing.T){
 if os.Getenv("FA_RUNTIME_SOCKET")=="" {t.Skip("explicit isolated runtime runner only")}
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 client:=newAttachmentClient();client.path=os.Getenv("FA_RUNTIME_SOCKET")
 ctrl:=&runtimeClient{attachmentController:client}
 dir:=os.Getenv("FA_RUNTIME_DIR");logger:=zerolog.New(os.Stderr);shutdown:=true
 p:=&Pool{config:&PoolConfig{Name:"development",Runner:&RunnerConfig{Name:"fixture"},ShutdownOnExit:&shutdown,Firecracker:&FirecrackerConfig{Metadata:map[string]interface{}{}}},attachments:ctrl,registrar:runtimeRegistrar{},logger:&logger,ctx:ctx,cancel:cancel,machinesMu:&sync.Mutex{},machines:map[string]*Machine{},nextCID:&atomic.Uint32{}}
 if os.Getenv("FA_RUNTIME_KERNEL")!="" {
  p.config.Firecracker.BinaryPath=os.Getenv("FA_RUNTIME_FIRECRACKER")
  p.config.Firecracker.KernelImagePath=os.Getenv("FA_RUNTIME_KERNEL")
  p.config.Firecracker.KernelArgs="console=ttyS0 reboot=k panic=1 pci=off"
  p.config.Firecracker.MachineConfig=FirecrackerMachineConfig{VcpuCount:1,MemSizeMib:512}
 }
 exited:=make(chan struct{});var once sync.Once;var tap *os.File
 p.resources=&machineResources{directory:dir,
 ensureImage:func(context.Context)(containerd.Image,error){return nil,nil},
 lease:func(c context.Context,_ string)(context.Context,func(context.Context)error,error){return c,func(context.Context)error{return nil},nil},
 snapshot:func(context.Context,containerd.Image,string)([]mount.Mount,error){return []mount.Mount{{Source:os.Getenv("FA_RUNTIME_ROOTFS")}},nil},
 openLog:os.Create,
 newMachine:func(c context.Context,cfg firecracker.Config,opts ...firecracker.Opt)(*firecracker.Machine,error){
  if cfg.NetworkInterfaces[0].CNIConfiguration!=nil || cfg.NetworkInterfaces[0].StaticConfiguration.HostDevName!=ctrl.lease.Data.Tap{return nil,fmt.Errorf("unsafe SDK attachment")}
  if os.Getenv("FA_RUNTIME_KERNEL")!="" {cfg.KernelImagePath=os.Getenv("FA_RUNTIME_KERNEL");return firecracker.NewMachine(c,cfg,opts...)}
  return &firecracker.Machine{Cfg:cfg},nil
 },
 start:func(c context.Context,m *firecracker.Machine)error{
  if os.Getenv("FA_RUNTIME_KERNEL")!="" {return m.Start(c)}
  // Exact Firecracker v1.18 flags: TAP|NO_PI|VNET_HDR, no multiqueue.
  var e error;tap,e=os.OpenFile("/dev/net/tun",os.O_RDWR,0);if e!=nil{return e}
  var ifr [40]byte;copy(ifr[:16],[]byte(ctrl.lease.Data.Tap));*(*uint16)(unsafe.Pointer(&ifr[16]))=0x5002
  _,_,errno:=syscall.Syscall(syscall.SYS_IOCTL,tap.Fd(),0x400454ca,uintptr(unsafe.Pointer(&ifr[0])));if errno!=0{return errno}
  // Firecracker sets virtio_net_hdr_v1 size after open; kernel default is 10.
  size:=int32(12);_,_,errno=syscall.Syscall(syscall.SYS_IOCTL,tap.Fd(),0x400454d8,uintptr(unsafe.Pointer(&size)));if errno!=0{return errno}
  return nil
 },
 stop:func(m *firecracker.Machine)error{if tap!=nil{tap.Close()};once.Do(func(){close(exited)});if os.Getenv("FA_RUNTIME_KERNEL")!=""{return m.StopVMM()};return nil},
 wait:func(c context.Context,m *firecracker.Machine)error{if os.Getenv("FA_RUNTIME_KERNEL")!=""{return m.Wait(c)};<-exited;return nil},
 }
 if e:=p.createMachine(ctx);e!=nil{t.Fatal(e)}
 if endpoint:=os.Getenv("FA_RUNTIME_FD_SOCKET");endpoint!="" && tap!=nil {
  conn,e:=net.ListenUnixgram("unixgram",&net.UnixAddr{Name:filepath.Join(dir,"sender.sock"),Net:"unixgram"});if e!=nil{t.Fatal(e)}
  _,_,e=conn.WriteMsgUnix([]byte("single-queue"),syscall.UnixRights(int(tap.Fd())),&net.UnixAddr{Name:endpoint,Net:"unixgram"});conn.Close();if e!=nil{t.Fatal(e)}
 }
 data,_:=json.Marshal(map[string]interface{}{"generation":ctrl.lease.Generation,"attachment":ctrl.lease.Data,"pid":os.Getpid(),"real_vmm":os.Getenv("FA_RUNTIME_KERNEL")!=""})
 if e:=os.WriteFile(filepath.Join(dir,"ready.json"),data,0600);e!=nil{t.Fatal(e)}
 deadline:=time.Now().Add(90*time.Second)
 for {if _,e:=os.Stat(filepath.Join(dir,"stop"));e==nil{break};if time.Now().After(deadline){t.Fatal("fixture bound")};time.Sleep(20*time.Millisecond)}
 // Close external VMM queue before production revoke/reap checks.
 if tap!=nil{tap.Close()};once.Do(func(){close(exited)})
 p.cleanupWg.Wait()
}
