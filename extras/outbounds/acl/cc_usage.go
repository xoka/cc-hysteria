package acl

// FORK (cc): which of the fork's env fields the rules reference explicitly
// (CC-FORK.md, patches 1 and 2), and the auth.id / auth.tags part of the
// cache key bookkeeping of usageVisitor.

import (
	"strings"

	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/parser"
)

// Usage tells which of the fork's env fields the expressions reference.
type Usage struct {
	Protocol bool // the protocol identifier
	AuthTags bool // an auth.tags member access
}

// RulesUsage returns which of the fork's env fields the rules reference
// explicitly: the identifier protocol and the member access auth.tags. Fields
// only reachable through $env or a bare auth (e.g. let a = auth) do not count,
// so that such upstream-valid rules keep running on the upstream engine. Rules
// that fail to parse are skipped (Compile reports them).
func RulesUsage(rules []Rule) Usage {
	var v ccExplicitUsage
	for _, r := range rules {
		match := strings.TrimSpace(r.Match)
		if match == "" || match == "true" {
			continue
		}
		tree, err := parser.Parse(match)
		if err != nil {
			continue
		}
		ast.Walk(&tree.Node, &v)
	}
	return v.Usage
}

type ccExplicitUsage struct{ Usage }

func (v *ccExplicitUsage) Visit(node *ast.Node) {
	switch n := (*node).(type) {
	case *ast.IdentifierNode:
		if n.Value == "protocol" {
			v.Protocol = true
		}
	case *ast.MemberNode:
		ident, ok := n.Node.(*ast.IdentifierNode)
		prop, ok2 := n.Property.(*ast.StringNode)
		if ok && ok2 && ident.Value == "auth" && prop.Value == "tags" {
			v.AuthTags = true
		}
	}
}

// visitAuthMember records auth.id and auth.tags member accesses.
func (v *usageVisitor) visitAuthMember(n *ast.MemberNode) {
	prop, ok := n.Property.(*ast.StringNode)
	if !ok {
		return
	}
	switch prop.Value {
	case "id":
		v.Fields |= keyAuthID
		v.authMembers++
	case "tags":
		v.Fields |= keyAuthTags
		v.authMembers++
	}
}
