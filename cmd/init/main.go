// Command init creates a local console credential exactly once.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log"
	"os"
)

func initialize() error {
	if _, err := os.Lstat(".env"); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	template, err := os.ReadFile(".env.example")
	if err != nil {
		return err
	}
	if bytes.Count(template, []byte("ADMIN_TOKEN=\n")) != 1 {
		return errors.New("expected one empty ADMIN_TOKEN")
	}
	token := make([]byte, 36)
	rand.Read(token)
	data := bytes.Replace(template, []byte("ADMIN_TOKEN=\n"), []byte("ADMIN_TOKEN="+base64.RawURLEncoding.EncodeToString(token)+"\n"), 1)
	f, err := os.CreateTemp(".", ".env.init-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	// Publish atomically without replacing an existing credential.
	err = os.Link(f.Name(), ".env")
	if os.IsExist(err) {
		return nil
	}
	return err
}

func main() {
	if err := initialize(); err != nil {
		log.Fatal(err)
	}
}
