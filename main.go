package main

// This magical comment tells Go to automatically compile the C code using clang
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang bpf net_monitor.c

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// Helper to convert PID into a human-readable process name
func getComm(pid uint32) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func main() {
	// Allow the current process to lock memory for eBPF resources
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	// Load pre-compiled eBPF programs and maps into the kernel
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("Error loading objects (are you running as root?): %v", err)
	}
	defer objs.Close()

	// Attach the kprobe to tcp_sendmsg
	kp, err := link.Kprobe("tcp_sendmsg", objs.bpfPrograms.TcpSendmsg, nil)
	if err != nil {
		log.Fatalf("opening kprobe: %s", err)
	}
	defer kp.Close()

	// Handle Ctrl+C gracefully
	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)

	fmt.Print("\033[?25l")       // Hide terminal cursor
	defer fmt.Print("\033[?25h") // Restore cursor on exit

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			var pid uint32
			var bytes uint64
			iter := objs.TxBytes.Iterate()

			type stat struct {
				pid   uint32
				comm  string
				bytes uint64
			}
			var stats []stat

			// Read all entries from the kernel memory map
			for iter.Next(&pid, &bytes) {
				stats = append(stats, stat{pid: pid, comm: getComm(pid), bytes: bytes})
			}

			// Sort by bytes sent (highest first)
			sort.Slice(stats, func(i, j int) bool {
				return stats[i].bytes > stats[j].bytes
			})

			// Clear screen and draw the UI
			fmt.Print("\033[H\033[2J")
			fmt.Println("🚀 eBPF Network Monitor (Live tcp_sendmsg Tracking)")
			fmt.Println(strings.Repeat("-", 60))
			fmt.Printf("\033[1m%-10s %-25s %-15s\033[0m\n", "PID", "PROCESS", "TX BYTES")
			fmt.Println(strings.Repeat("-", 60))

			for i, s := range stats {
				if i >= 15 { // Show top 15 processes only
					break
				}
				fmt.Printf("%-10d %-25s %-15d\n", s.pid, s.comm, s.bytes)
			}

		case <-stopper:
			fmt.Println("\nDetaching eBPF probe and exiting...")
			return
		}
	}
}