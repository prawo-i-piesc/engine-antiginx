package PermissionsPolicyTest

import (
	"errors"
	"strings"
)

// The Permissions-Policy header is a structured field dictionary (RFC 9651). Browsers parse it
// strictly: one syntax error anywhere, a trailing comma included, and the whole header is
// discarded, so this parser fails the same way instead of salvaging the parts it understands.

// Kinds of bare item that matter to a policy; every other kind is reported as itemOther.
const (
	itemToken = iota
	itemString
	itemOther
)

// sfItem is one bare item: a token, a string, or anything else (number, boolean, bytes).
type sfItem struct {
	kind  int
	value string
}

// sfMember is the value of one dictionary key: an item or an inner list of items. Parameters
// are parsed for validity but not kept; report-to is the only one a policy defines and it
// does not change the allowlist.
type sfMember struct {
	isList bool
	item   sfItem
	list   []sfItem
}

// sfDictionary keeps the keys in the order they first appeared, a repeated key taking the
// last value as RFC 9651 requires.
type sfDictionary struct {
	keys    []string
	members map[string]sfMember
}

var errSyntax = errors.New("not a structured field dictionary")

// parseDictionary parses a header value as a structured field dictionary.
func parseDictionary(input string) (sfDictionary, error) {
	p := &sfParser{input: strings.Trim(input, " \t")}
	dictionary := sfDictionary{members: map[string]sfMember{}}
	if p.input == "" {
		return dictionary, nil
	}
	for {
		key, err := p.key()
		if err != nil {
			return sfDictionary{}, err
		}
		member := sfMember{item: sfItem{kind: itemOther, value: "?1"}}
		if p.consume('=') {
			if member, err = p.itemOrInnerList(); err != nil {
				return sfDictionary{}, err
			}
		} else if err = p.parameters(); err != nil {
			return sfDictionary{}, err
		}
		if _, seen := dictionary.members[key]; !seen {
			dictionary.keys = append(dictionary.keys, key)
		}
		dictionary.members[key] = member

		p.skip(" \t")
		if p.done() {
			return dictionary, nil
		}
		if !p.consume(',') {
			return sfDictionary{}, errSyntax
		}
		p.skip(" \t")
		if p.done() {
			return sfDictionary{}, errSyntax // trailing comma
		}
	}
}

type sfParser struct {
	input string
	pos   int
}

func (p *sfParser) done() bool { return p.pos >= len(p.input) }

func (p *sfParser) peek() byte {
	if p.done() {
		return 0
	}
	return p.input[p.pos]
}

func (p *sfParser) consume(c byte) bool {
	if p.peek() == c && !p.done() {
		p.pos++
		return true
	}
	return false
}

func (p *sfParser) skip(chars string) {
	for !p.done() && strings.IndexByte(chars, p.input[p.pos]) >= 0 {
		p.pos++
	}
}

// key parses a dictionary or parameter key: a lowercase letter or *, then lowercase letters,
// digits, _, -, . and *.
func (p *sfParser) key() (string, error) {
	start := p.pos
	if c := p.peek(); !(c >= 'a' && c <= 'z') && c != '*' {
		return "", errSyntax
	}
	for !p.done() {
		c := p.input[p.pos]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("_-.*", c) >= 0) {
			break
		}
		p.pos++
	}
	return p.input[start:p.pos], nil
}

func (p *sfParser) itemOrInnerList() (sfMember, error) {
	if p.consume('(') {
		list := []sfItem{}
		for {
			p.skip(" ")
			if p.consume(')') {
				return sfMember{isList: true, list: list}, p.parameters()
			}
			item, err := p.bareItem()
			if err != nil {
				return sfMember{}, err
			}
			if err = p.parameters(); err != nil {
				return sfMember{}, err
			}
			list = append(list, item)
			if c := p.peek(); c != ' ' && c != ')' {
				return sfMember{}, errSyntax
			}
		}
	}
	item, err := p.bareItem()
	if err != nil {
		return sfMember{}, err
	}
	return sfMember{item: item}, p.parameters()
}

// parameters parses ;key[=value] pairs, which a policy may carry (report-to) but which do
// not affect the allowlist.
func (p *sfParser) parameters() error {
	for p.consume(';') {
		p.skip(" ")
		if _, err := p.key(); err != nil {
			return err
		}
		if p.consume('=') {
			if _, err := p.bareItem(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *sfParser) bareItem() (sfItem, error) {
	c := p.peek()
	switch {
	case p.done():
		return sfItem{}, errSyntax
	case c == '"':
		return p.str()
	case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '*':
		return p.token(), nil
	case c == '-' || c >= '0' && c <= '9':
		return p.number()
	case c == '?':
		p.pos++
		if !p.consume('0') && !p.consume('1') {
			return sfItem{}, errSyntax
		}
		return sfItem{kind: itemOther}, nil
	case c == ':':
		p.pos++
		for !p.done() && p.peek() != ':' {
			if b := p.peek(); !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.IndexByte("+/=", b) >= 0) {
				return sfItem{}, errSyntax
			}
			p.pos++
		}
		if !p.consume(':') {
			return sfItem{}, errSyntax
		}
		return sfItem{kind: itemOther}, nil
	}
	return sfItem{}, errSyntax
}

func (p *sfParser) str() (sfItem, error) {
	p.pos++ // opening quote
	var value strings.Builder
	for !p.done() {
		c := p.input[p.pos]
		p.pos++
		switch {
		case c == '\\':
			if next := p.peek(); next == '"' || next == '\\' {
				value.WriteByte(next)
				p.pos++
				continue
			}
			return sfItem{}, errSyntax
		case c == '"':
			return sfItem{kind: itemString, value: value.String()}, nil
		case c < 0x20 || c > 0x7e:
			return sfItem{}, errSyntax
		}
		value.WriteByte(c)
	}
	return sfItem{}, errSyntax
}

// token parses a token: a letter or *, then tchar, : and /.
func (p *sfParser) token() sfItem {
	start := p.pos
	p.pos++
	for !p.done() {
		c := p.input[p.pos]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~:/", c) >= 0) {
			break
		}
		p.pos++
	}
	return sfItem{kind: itemToken, value: p.input[start:p.pos]}
}

func (p *sfParser) number() (sfItem, error) {
	p.consume('-')
	digits := 0
	for !p.done() && (p.peek() >= '0' && p.peek() <= '9' || p.peek() == '.') {
		p.pos++
		digits++
	}
	if digits == 0 {
		return sfItem{}, errSyntax
	}
	return sfItem{kind: itemOther}, nil
}
