// Command parser is the oracle of the rule-list parser of agh-filtering.  Each
// line of the input is "<limit> <hex data>", each line of the output is
// "<rules> <written> <checksum> <hex title> <hex output> <hex error>".  An empty
// string is written as "-".
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
	"github.com/AdguardTeam/golibs/ioutil"
)

func enc(b []byte) string {
	if len(b) == 0 {
		return "-"
	}

	return hex.EncodeToString(b)
}

func main() {
	in := bufio.NewReader(os.Stdin)
	buf := make([]byte, rulelist.DefaultRuleBufSize)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}

		limitStr, dataStr, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		limit, err := strconv.ParseUint(limitStr, 10, 63)
		if err != nil {
			log.Fatal(err)
		}

		var data []byte
		if dataStr != "-" {
			data, err = hex.DecodeString(dataStr)
			if err != nil {
				log.Fatal(err)
			}
		}

		dst := &bytes.Buffer{}
		src := ioutil.LimitReader(bytes.NewReader(data), limit)
		res, err := rulelist.NewParser().Parse(dst, src, buf)

		var msg string
		if err != nil {
			msg = err.Error()
			// The counts of a failed parse aren't used.
			res = &rulelist.ParseResult{}
		}

		fmt.Printf(
			"%d %d %d %s %s %s\n",
			res.RulesCount,
			res.BytesWritten,
			res.Checksum,
			enc([]byte(res.Title)),
			enc(dst.Bytes()),
			enc([]byte(msg)),
		)
	}
}
