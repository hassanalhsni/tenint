package contracts

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPublishedSchemasMatchTemplates(t *testing.T) {
	for _, name := range Names {
		expected, e := Templates.ReadFile("templates/" + name)
		if e != nil {
			t.Fatal(e)
		}
		published, e := os.ReadFile(filepath.Join("..", "..", "schemas", name))
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(expected, published) {
			t.Fatalf("schema %s changed", name)
		}
	}
}
