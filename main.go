package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func main() {
	var identityFile string
	var port string
	var targetPath string

	// Standard flags
	flag.StringVar(&identityFile, "i", "", "identity_file (public key)")
	flag.StringVar(&port, "p", "22", "Port to connect to on the remote host")
	flag.StringVar(&targetPath, "t", ".ssh/authorized_keys", "the path on the target system where the keys should be added")
	flag.Parse()

	args := flag.Args()
	if len(args) != 1 {
		fmt.Println("Usage: ssh-copy-id [-i [identity_file]] [-p port] [-t target_path] [user@]hostname")
		os.Exit(1)
	}

	target := args[0]

	// Determine the current user cross-platform
	defaultUser := os.Getenv("USER") // Linux/macOS
	if defaultUser == "" {
		defaultUser = os.Getenv("USERNAME") // Windows
	}
	if defaultUser == "" {
		// Fallback to os/user
		if currentUser, err := user.Current(); err == nil {
			defaultUser = currentUser.Username
			// On Windows, user.Current() might return "DOMAIN\User", we just want "User"
			if strings.Contains(defaultUser, "\\") {
				parts := strings.Split(defaultUser, "\\")
				defaultUser = parts[len(parts)-1]
			}
		}
	}
	if defaultUser == "" {
		defaultUser = "root" // Ultimate fallback
	}

	targetUser := defaultUser
	host := target

	// Parse user@host
	if strings.Contains(target, "@") {
		parts := strings.SplitN(target, "@", 2)
		targetUser = parts[0]
		host = parts[1]
	}

	// 1. Locate the Public Key
	pubKeyPath, pubKeyContent, err := getPubKey(identityFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Source of key(s) to be installed: \"%s\"\n", pubKeyPath)

	var authMethods []ssh.AuthMethod

	// 2. Try to load the corresponding Private Key for initial Auth
	privKeyPath := strings.TrimSuffix(pubKeyPath, ".pub")
	if privBytes, err := os.ReadFile(privKeyPath); err == nil {
		if signer, err := ssh.ParsePrivateKey(privBytes); err == nil {
			authMethods = append(authMethods, ssh.PublicKeys(signer))
		}
	}

	// 3. Fallback to Password Authentication with Safe Terminal Restoration
	authMethods = append(authMethods, ssh.PasswordCallback(func() (string, error) {
		fmt.Printf("%s@%s's password: ", targetUser, host)

		fd := int(os.Stdin.Fd())
		oldState, err := term.GetState(fd)
		if err != nil {
			return "", err
		}

		// Setup signal catching to safely restore terminal state on Ctrl+C
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sigChan
			term.Restore(fd, oldState)
			fmt.Println()
			os.Exit(1)
		}()

		bytePassword, err := term.ReadPassword(fd)
		fmt.Println()

		// Stop intercepting signals once we successfully get the password
		signal.Stop(sigChan)

		return string(bytePassword), err
	}))

	config := &ssh.ClientConfig{
		User:            targetUser,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // Simplified for utility script
	}

	addr := fmt.Sprintf("%s:%s", host, port)
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		fmt.Printf("Connection failed: %v\n", err)
		os.Exit(1)
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		fmt.Printf("Failed to create session: %v\n", err)
		os.Exit(1)
	}
	defer session.Close()

	// 4. Validate and extract base64 part to prevent duplicates safely
	pubKeyContent = strings.TrimSpace(pubKeyContent)
	parts := strings.Fields(pubKeyContent)
	if len(parts) < 2 {
		fmt.Println("Error: Invalid public key format.")
		os.Exit(1)
	}
	keyPart := parts[1]

	// Shell command dynamically evaluates the directory path of the target file
	cmd := fmt.Sprintf(`sh -c 'TARGET="%s"; DIR=$(dirname "$TARGET"); umask 077; mkdir -p "$DIR"; if ! grep -qF "%s" "$TARGET" 2>/dev/null; then echo "%s" >> "$TARGET"; echo "KEY_ADDED"; else echo "KEY_ALREADY_EXISTS"; fi'`, targetPath, keyPart, pubKeyContent)

	out, err := session.CombinedOutput(cmd)
	if err != nil {
		fmt.Printf("Failed to execute command on remote: %v\nOutput: %s\n", err, string(out))
		os.Exit(1)
	}

	result := strings.TrimSpace(string(out))
	if result == "KEY_ALREADY_EXISTS" {
		fmt.Println("\nThe key is already installed on the remote machine. No changes made.")
	} else {
		fmt.Println("\nNumber of key(s) added: 1")
		fmt.Printf("\nNow try logging into the machine, with:   \"ssh -p '%s' '%s'\"\n", port, target)
		fmt.Println("and check to make sure that only the key(s) you wanted were added.")
	}
}

// getPubKey handles retrieving the public key via explicit flag or default paths
func getPubKey(identity string) (string, string, error) {
	if identity != "" {
		// Try the exact path provided
		content, err := os.ReadFile(identity)
		if err == nil {
			return identity, string(content), nil
		}
		// Mimic Linux behavior: if user provided private key path, check for .pub
		if !strings.HasSuffix(identity, ".pub") {
			pubPath := identity + ".pub"
			content, err := os.ReadFile(pubPath)
			if err == nil {
				return pubPath, string(content), nil
			}
		}
		return "", "", fmt.Errorf("could not read identity file: %s", identity)
	}

	// Default path detection using os.UserHomeDir()
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", "", fmt.Errorf("could not determine user home directory: %v", err)
	}

	defaults := []string{
		filepath.Join(homeDir, ".ssh", "id_ed25519.pub"),
		filepath.Join(homeDir, ".ssh", "id_ecdsa.pub"),
		filepath.Join(homeDir, ".ssh", "id_rsa.pub"),
	}

	for _, path := range defaults {
		content, err := os.ReadFile(path)
		if err == nil {
			return path, string(content), nil
		}
	}

	return "", "", fmt.Errorf("no default public keys found. Generate one using 'ssh-keygen'")
}
