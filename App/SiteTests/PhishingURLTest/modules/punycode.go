package modules

import (
	"errors"
	"strings"
)

// An internationalised hostname reaches the test either in Unicode (pаypal.com) or in the
// ASCII form a browser shows and a link usually carries (xn--pypal-4ve.com). The homograph
// check compares characters, so each xn-- label is decoded first (Punycode, RFC 3492).

// decodeHostname returns the hostname with every xn-- label decoded to Unicode. A label
// that does not decode is kept as it is.
func decodeHostname(host string) string {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if !strings.HasPrefix(label, "xn--") {
			continue
		}
		if decoded, err := decodePunycode(label[len("xn--"):]); err == nil {
			labels[i] = decoded
		}
	}
	return strings.Join(labels, ".")
}

// Punycode parameters (RFC 3492, section 5).
const (
	punyBase        = 36
	punyTMin        = 1
	punyTMax        = 26
	punySkew        = 38
	punyDamp        = 700
	punyInitialBias = 72
	punyInitialN    = 128
)

var errPunycode = errors.New("invalid punycode")

// decodePunycode decodes one label without its xn-- prefix (RFC 3492, section 6.2).
func decodePunycode(input string) (string, error) {
	output := []rune{}
	if delimiter := strings.LastIndexByte(input, '-'); delimiter >= 0 {
		for _, c := range input[:delimiter] {
			if c >= 0x80 {
				return "", errPunycode
			}
			output = append(output, c)
		}
		input = input[delimiter+1:]
	}

	n, i, bias := punyInitialN, 0, punyInitialBias
	for pos := 0; pos < len(input); {
		oldI, w := i, 1
		for k := punyBase; ; k += punyBase {
			if pos >= len(input) {
				return "", errPunycode
			}
			digit := punyDigit(input[pos])
			pos++
			if digit < 0 || digit > (1<<30-i)/w {
				return "", errPunycode
			}
			i += digit * w
			t := max(punyTMin, min(punyTMax, k-bias))
			if digit < t {
				break
			}
			w *= punyBase - t
		}
		bias = punyAdapt(i-oldI, len(output)+1, oldI == 0)
		n += i / (len(output) + 1)
		i %= len(output) + 1
		if n > 0x10FFFF {
			return "", errPunycode
		}
		output = append(output[:i], append([]rune{rune(n)}, output[i:]...)...)
		i++
	}
	return string(output), nil
}

func punyDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c-'0') + 26
	case c >= 'a' && c <= 'z':
		return int(c - 'a')
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	}
	return -1
}

func punyAdapt(delta, points int, first bool) int {
	if first {
		delta /= punyDamp
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > ((punyBase-punyTMin)*punyTMax)/2 {
		delta /= punyBase - punyTMin
		k += punyBase
	}
	return k + (punyBase-punyTMin+1)*delta/(delta+punySkew)
}
