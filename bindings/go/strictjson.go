package authtoken

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"math"
	"strconv"
)

const (
	maxDepth   = 8
	maxInteger = 1<<53 - 1
)

// object keeps the values as text, so that a number is judged by what was written.
type object map[string]jsontext.Value

// parseObject reads one JSON object by rules J1 to J4 of the contract. The decoder itself refuses
// broken UTF-8, half of a surrogate pair and a repeated name. With compact, J5 and J6 apply too.
func parseObject(text []byte, compact bool) (object, bool) {
	var written bytes.Buffer
	reader := jsontext.NewDecoder(bytes.NewReader(text))
	writer := jsontext.NewEncoder(&written)
	for {
		token, err := reader.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || reader.StackDepth() > maxDepth {
			return nil, false
		}
		if token.Kind() == '0' && !isAllowedNumber(token.String(), compact) {
			return nil, false
		}
		if writer.WriteToken(token) != nil {
			return nil, false
		}
	}
	if compact && !bytes.Equal(bytes.TrimSuffix(written.Bytes(), []byte("\n")), text) {
		return nil, false
	}

	var fields object
	// Refuses a second value after the first one and anything but an object. `null` leaves nil.
	if json.Unmarshal(text, &fields) != nil || fields == nil {
		return nil, false
	}
	return fields, true
}

// isAllowedNumber refuses non-finite and overflowing numbers (such as 1e400, -1e400, Infinity,
// -Infinity, NaN) in any JWKS field (rule S1) and enforces exact safe integers when compact (J6).
func isAllowedNumber(text string, compact bool) bool {
	if compact {
		return isInteger(text)
	}
	number, err := strconv.ParseFloat(text, 64)
	return err == nil && !math.IsNaN(number) && !math.IsInf(number, 0)
}

func isInteger(text string) bool {
	number, err := strconv.ParseInt(text, 10, 64)
	return err == nil && -maxInteger <= number && number <= maxInteger &&
		strconv.FormatInt(number, 10) == text
}

func readString(value jsontext.Value) (string, bool) {
	if value.Kind() != '"' {
		return "", false
	}
	text, err := jsontext.AppendUnquote(nil, value)
	return string(text), err == nil
}

// readInteger reads a number from 0 to 2^53 - 1.
func readInteger(value jsontext.Value) (int64, bool) {
	text := string(value)
	if value.Kind() != '0' || !isInteger(text) {
		return 0, false
	}
	number, err := strconv.ParseInt(text, 10, 64)
	return number, err == nil && number >= 0
}

// readStrings reads a list in which every item is a string that fits.
func readStrings(value jsontext.Value, fits func(string) bool) ([]string, bool) {
	var items []jsontext.Value
	if value.Kind() != '[' || json.Unmarshal(value, &items) != nil {
		return nil, false
	}
	texts := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := readString(item)
		if !ok || !fits(text) {
			return nil, false
		}
		texts = append(texts, text)
	}
	return texts, true
}
