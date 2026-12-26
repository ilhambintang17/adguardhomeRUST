package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// printProperties prints the known Go regexp Unicode property names and their
// normalized targets. Regex-syntax knows additional names and property types.
func printProperties() {
	canonical := strings.NewReplacer(" ", "", "_", "", "-", "")
	names := map[string]string{}
	for name := range unicode.Categories {
		names[canonical.Replace(strings.ToLower(name))] = "gc=" + name
	}
	for name, category := range unicode.CategoryAliases {
		names[canonical.Replace(strings.ToLower(name))] = "gc=" + category
	}
	for name := range unicode.Scripts {
		names[canonical.Replace(strings.ToLower(name))] = "sc=" + name
	}
	fmt.Printf("# Go %s. Generated with go run ./rust/oracle/urlfilter -go-unicode-properties.\n", unicode.Version)
	for _, name := range slices.Sorted(maps.Keys(names)) {
		fmt.Printf("%s\t%s\n", name, names[name])
	}
}
