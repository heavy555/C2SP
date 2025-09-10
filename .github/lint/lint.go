// This program checks that all specs in the root directory are listed in the
// README.md file.
package main

import (
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// main is the entry point of the program. It checks that all specs in the root
// directory are listed in the README.md file.
func main() {
	specs, err := filepath.Glob("../../*.md")
	if err != nil {
		panic(err)
	}
	for i := range specs {
		specs[i] = filepath.Base(specs[i])
		specs[i] = strings.TrimSuffix(specs[i], ".md")
	}
	sort.Slice(specs, func(i, j int) bool {
		return strings.ToLower(specs[i]) < strings.ToLower(specs[j])
	})

	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		panic(err)
	}

	for _, spec := range specs {
		if !strings.Contains(string(readme), "(https://c2sp.org/"+spec+")") {
			log.Fatal("README.md does not contain " + spec)
		}
	}
}
