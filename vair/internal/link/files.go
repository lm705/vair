package link

import (
	"fmt"
	"os"
	"strings"
)

// A link comes from somebody else: a subscription, a public list, a chat. The
// engines take more from it than a server's address, and some of that is files of
// this computer. None of it is needed to connect:
//
//   - a file written to: xray adds a connection's TLS keys to masterKeyLog, and
//     its xdrive transport keeps a folder of its own in place of a server;
//   - a file on another computer. Windows opens \\server\share by itself and signs
//     in there with the user's name and the hash of their password, around the VPN.
//
// A file read on this computer stays, for a certificate or an SSH key of the
// user's own: nothing of it leaves, and one that is not there is an error.

// filesRefused is what is wrong with the files a node names, nil if nothing.
func (n *Node) filesRefused() error {
	if sp := n.Stream(); sp != nil {
		for _, text := range []string{sp.Extra, sp.FinalMask} {
			if err := filesIn(JSONObject(text)); err != nil {
				return err
			}
		}
	}
	if n.SS != nil {
		if err := pluginFile(n.SS.PluginOpts); err != nil {
			return err
		}
	}
	if n.JSON != nil {
		return filesIn(n.JSON.Outbound)
	}
	return nil
}

// filesIn looks through a whole object of xray's or sing-box's, wherever a field
// is and in whatever case: the engines do not mind the case, and the next release
// of theirs has the same field in another place.
func filesIn(v interface{}) error {
	switch x := v.(type) {
	case map[string]interface{}:
		for key, value := range x {
			key = strings.ToLower(key)
			if key == "headers" || key == "extra_headers" {
				continue // names of the user's own, no fields
			}
			if err := fileField(key, value); err != nil {
				return err
			}
			if err := filesIn(value); err != nil {
				return err
			}
		}
	case []interface{}:
		for _, value := range x {
			if err := filesIn(value); err != nil {
				return err
			}
		}
	}
	return nil
}

func fileField(key string, value interface{}) error {
	if key == "xdrivesettings" && value != nil {
		return fmt.Errorf("the xdrive transport goes to a folder or a storage service, not to the server")
	}
	s, _ := value.(string)
	switch {
	case s == "":
	case key == "masterkeylog":
		if s != "none" {
			return fmt.Errorf("masterKeyLog is not allowed: it writes the keys of the connection to a file")
		}
	case key == "plugin_opts":
		return pluginFile(s)
	case key == "certificatefile", key == "keyfile", key == "script", key == "netns",
		strings.HasSuffix(key, "_path"), strings.HasSuffix(key, "_directory"):
		return onThisComputer(key, s)
	}
	return nil
}

// pluginFile looks at the one option of a Shadowsocks plugin that is a file. The
// options are "a;b=c", with a backslash before a character taken as it is.
func pluginFile(opts string) error {
	var option strings.Builder
	check := func() error {
		name, value, _ := strings.Cut(option.String(), "=")
		option.Reset()
		if strings.EqualFold(strings.TrimSpace(name), "cert") {
			return onThisComputer("cert", value)
		}
		return nil
	}
	for i := 0; i < len(opts); i++ {
		switch {
		case opts[i] == ';':
			if err := check(); err != nil {
				return err
			}
			continue
		case opts[i] == '\\' && i+1 < len(opts):
			i++
		}
		option.WriteByte(opts[i])
	}
	return check()
}

// onThisComputer refuses a path that Windows takes for another computer's, or for
// a device: with two slashes of either kind ahead, or \??\. sing-box puts the
// environment's variables into some paths, and one that is not there leaves
// nothing in its place.
func onThisComputer(key, p string) error {
	for _, p := range []string{p, os.ExpandEnv(p), os.Expand(p, func(string) string { return "" })} {
		p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
		if strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/??/") {
			return fmt.Errorf("%s is not allowed to name a file on another computer", key)
		}
	}
	return nil
}
