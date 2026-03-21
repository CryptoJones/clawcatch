package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

const logFileName = "openclaw.log"

// Standard well-known OpenClaw ports
// 18789: Default WebSocket Gateway
// 18791: Browser-based control access
// 9090: Default service mode / local dashboard
var ports = []string{"18789", "18791", "9090"}

func main() {
	// Open the log file for appending; create it if it doesn't exist
	file, err := os.OpenFile(logFileName, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatalf("Failed to open log file: %v", err)
	}
	defer file.Close()

	// logger writes to disk; consoleLogger writes to stdout for live monitoring
	fileLogger := log.New(file, "", 0) // Raw logging for the file to keep payloads clean
	consoleLogger := log.New(os.Stdout, "", log.LstdFlags)

	var wg sync.WaitGroup
	consoleLogger.Println("Starting OpenClaw honeypot service...")

	// Start a TCP listener for each target port
	for _, port := range ports {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			startListener(p, fileLogger, consoleLogger)
		}(port)
	}

	// Block the main thread to keep listeners active
	wg.Wait()
}

func startListener(port string, fileLogger, consoleLogger *log.Logger) {
	address := fmt.Sprintf("0.0.0.0:%s", port)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		consoleLogger.Printf("Error starting listener on %s (Port may be in use): %v\n", address, err)
		return
	}
	defer listener.Close()

	consoleLogger.Printf("Listening for simulated OpenClaw traffic on %s\n", address)

	for {
		conn, err := listener.Accept()
		if err != nil {
			consoleLogger.Printf("Error accepting connection on port %s: %v\n", port, err)
			continue
		}

		// Handle the connection asynchronously
		go handleConnection(conn, port, fileLogger, consoleLogger)
	}
}

func handleConnection(conn net.Conn, port string, fileLogger, consoleLogger *log.Logger) {
	// The defer statement ensures the socket is closed immediately after this function finishes
	defer conn.Close()

	remoteAddr := conn.RemoteAddr().String()
	timestamp := time.Now().Format(time.RFC3339)
	
	// Set a short read timeout to prevent attackers from hanging the socket (Slowloris defense)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))

	// Read up to 4KB of the initial request payload
	reader := bufio.NewReader(conn)
	buffer := make([]byte, 4096) 
	n, err := reader.Read(buffer)

	var payload string
	if err != nil {
		payload = fmt.Sprintf("<Failed to read payload or empty connection: %v>", err)
	} else {
		payload = string(buffer[:n])
	}

	// Format the log entry
	logEntry := fmt.Sprintf("=== Connection Received ===\nTime: %s\nTarget Port: %s\nSource IP: %s\nPayload:\n%s\n===========================\n", 
		timestamp, port, remoteAddr, payload)

	// Write the payload to openclaw.log
	fileLogger.Println(logEntry)
	
	// Alert the console
	consoleLogger.Printf("Captured request from %s on port %s. Payload saved to disk.\n", remoteAddr, port)
}
