// Package vrf names routing instances and what belongs to them. An instance
// has its own interfaces and routing tables; everything outside of the named
// instances is the default instance, whose name is empty.
package vrf

import (
	"fmt"
	"hash/fnv"
	"regexp"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
)

// Default is how users refer to the default instance.
const Default = "default"

const prefix = "vrf-"

// NameType is the type of instance names. With the prefix they must fit into
// the 15 characters of an interface name.
var NameType = schema.Func("<instance>", func(s string) (string, error) {
	if !validName.MatchString(s) {
		return "", fmt.Errorf("%q is not a valid instance: up to 11 letters, digits and -, with a letter first", s)
	}
	return s, nil
})

var validName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,10}$`)

// Instance is a routing instance with its part of the configuration.
type Instance struct {
	Name string
	Node *config.Node // the root for the default instance
}

// All returns all instances, the default one first.
func All(root *config.Node) []Instance {
	out := []Instance{{Node: root}}
	for _, n := range root.Entries("routing-instances") {
		out = append(out, Instance{n.Key, n})
	}
	return out
}

// Of returns the name of the instance that an interface belongs to.
func Of(root *config.Node, ifname string) string {
	for _, n := range root.Entries("routing-instances") {
		if slices.Contains(n.Strs("interface"), ifname) {
			return n.Key
		}
	}
	return ""
}

const selector = "routing-instance"

// Selector is the statement that says which instance a connection to a server
// uses.
func Selector() *schema.Node {
	return &schema.Node{Name: selector, Help: "Routing instance to connect from (default: default)", Kind: schema.Leaf, Type: NameType,
		Ref: []string{"routing-instances"}, RefName: func(v string) string {
			if v == Default {
				return ""
			}
			return v
		}}
}

// Selected returns the instance that a Selector in n names.
func Selected(n *config.Node) string {
	if v := n.Str(selector); v != Default {
		return v
	}
	return ""
}

// Device returns the name of the kernel device for an instance, or "" for the
// default one.
func Device(name string) string {
	if name == "" {
		return ""
	}
	return prefix + name
}

// Pattern matches all devices of instances in nftables.
const Pattern = prefix + "*"

// FromDevice is the opposite of Device. It returns "" for other devices.
func FromDevice(device string) string {
	name, ok := strings.CutPrefix(device, prefix)
	if !ok {
		return ""
	}
	return name
}

// Table returns the number of the kernel routing table for an instance. It
// follows from the name, so that it does not change when others come or go.
func Table(name string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return 1000 + int(h.Sum32()%(1<<30)) // clear of the tables that the kernel reserves
}
