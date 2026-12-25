package main

import (
	"encoding/json"
	"fmt"
	"github.com/tenint/tenint/internal/contracts"
	"os"
	"path/filepath"
)

func main() {
	if err := os.MkdirAll("schemas", 0755); err != nil {
		panic(err)
	}
	for _, name := range contracts.Names {
		data, err := contracts.Templates.ReadFile("templates/" + name)
		if err != nil {
			panic(err)
		}
		var value any
		if err = json.Unmarshal(data, &value); err != nil {
			panic(err)
		}
		if err = os.WriteFile(filepath.Join("schemas", name), data, 0644); err != nil {
			panic(err)
		}
		fmt.Println("generated", name)
	}
}
