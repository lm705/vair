package zapret

import (
	"strings"
	"testing"
)

// A strategy carried over with its own lists: each "#@list"/"#@addr" section
// runs with the lists it names, and only when the user chose its service.
const presetOwnLists = `--blob=zg_tls:@bin/zapretgui/tls.bin
--ipcache-lifetime=8400
--ipcache-hostname=0

#@list discord lists/zapretgui/discord-updates.txt
--filter-tcp=443 --lua-desync=hostfakesplit_multi:hosts=google.com,vimeo.com --new
#@list discord lists/zapretgui/discord.txt lists/zapretgui/discord-media.txt
--filter-tcp=80,443 --lua-desync=multisplit:pos=1 --new
#@addr telegram lists/zapretgui/ipset-telegram.txt
--filter-tcp=80,443,5222 --lua-desync=send:repeats=2 --lua-desync=syndata:blob=zg_tls --new
#@game
--filter-l7=stun,discord --lua-desync=fake:blob=zg_tls "--wf-raw-part=outbound and udp.PayloadLength>=20" --new
#@sites *
--filter-tcp=80,443 --lua-desync=fake:blob=zg_tls --new
`

func TestOwnListSections(t *testing.T) {
	secs, err := PresetSections([]byte(presetOwnLists))
	if err != nil {
		t.Fatal(err)
	}
	var lists, addrs int
	for _, s := range secs {
		if s.Lists != nil {
			if len(s.Sites) != 1 {
				t.Errorf("a list section names %v, want one service", s.Sites)
			}
			if s.Addr {
				addrs++
			} else {
				lists++
			}
		}
	}
	if lists != 2 || addrs != 1 {
		t.Fatalf("got %d list and %d address sections, want 2 and 1", lists, addrs)
	}
	ids, _ := PresetServices([]byte(presetOwnLists))
	if strings.Join(ids, ",") != "discord,telegram" {
		t.Errorf("PresetServices = %v, want discord, telegram", ids)
	}

	sel := Selection{
		Services: []ServiceList{{ID: "discord", File: "lists/discord.txt"}},
		Own:      "own.txt",
		Game:     true,
	}
	plan, err := PlanPreset([]byte(presetOwnLists), sel)
	if err != nil {
		t.Fatal(err)
	}
	args, err := BuildWinwsArgs(Command{Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	// Discord's sections run with their own lists, not the service's.
	for _, want := range []string{
		"--lua-desync=hostfakesplit_multi:hosts=google.com,vimeo.com --hostlist=lists/zapretgui/discord-updates.txt --new",
		"--lua-desync=multisplit:pos=1 --hostlist=lists/zapretgui/discord.txt --hostlist=lists/zapretgui/discord-media.txt --new",
		// The fallback: the chosen service's list and the user's own domains.
		"--lua-desync=fake:blob=zg_tls --hostlist=lists/discord.txt --hostlist=own.txt",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in\n%s", want, joined)
		}
	}
	// Telegram was not chosen: its section is left out.
	if strings.Contains(joined, "ipset-telegram") || strings.Contains(joined, "5222") {
		t.Errorf("an unchosen service's section is in the line:\n%s", joined)
	}

	// With Telegram chosen, its section runs by address.
	sel.Services = append(sel.Services, ServiceList{ID: "telegram", File: "lists/telegram.txt"})
	plan, err = PlanPreset([]byte(presetOwnLists), sel)
	if err != nil {
		t.Fatal(err)
	}
	args, _ = BuildWinwsArgs(Command{Plan: plan})
	if j := strings.Join(args, " "); !strings.Contains(j, "--lua-desync=syndata:blob=zg_tls --ipset=lists/zapretgui/ipset-telegram.txt --new") {
		t.Errorf("Telegram's section does not run by address:\n%s", j)
	}

	// Only the user's own domains: the list sections are all left out, the
	// fallback still runs.
	plan, err = PlanPreset([]byte(presetOwnLists), Selection{Own: "own.txt"})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range plan.Groups {
		for _, h := range append(append([]string{}, g.Hostlists...), g.Ipsets...) {
			if strings.Contains(h, "zapretgui") {
				t.Errorf("a list section runs with no service chosen: %v", g)
			}
		}
	}
}

func TestOwnListMarkersMalformed(t *testing.T) {
	for _, bad := range []string{
		"#@list discord\n--filter-tcp=443 --new\n",              // no list
		"#@list Discord! lists/a.txt\n--filter-tcp=443 --new\n", // not an id
		"#@addr x ../etc/passwd\n--filter-tcp=443 --new\n",      // outside the bundle
		"#@list x /abs/list.txt\n--filter-tcp=443 --new\n",      // absolute
	} {
		if _, err := PresetSections([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The engine-wide options a preset sets hold for the run: they go in front of
// the profiles in both engines' lines, once, and a section of them alone is no
// profile. A capture by content goes up with the service's ports on Windows
// and is dropped on Linux.
func TestEngineGlobalsAndRawParts(t *testing.T) {
	plan, err := PlanPreset([]byte(presetOwnLists), Selection{Own: "own.txt", Game: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(plan.Globals, " ") != "--ipcache-lifetime=8400 --ipcache-hostname=0" {
		t.Fatalf("Globals = %v", plan.Globals)
	}
	win, err := BuildWinwsArgs(Command{Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	first := func(args []string, prefix string) int {
		for i, a := range args {
			if strings.HasPrefix(a, prefix) {
				return i
			}
		}
		return -1
	}
	firstProfile := first(win, "--filter-")
	for _, g := range []string{"--ipcache-lifetime=8400", "--ipcache-hostname=0", "--wf-raw-part=outbound and udp.PayloadLength>=20"} {
		i := first(win, g)
		if i < 0 || i > firstProfile {
			t.Errorf("%s is not in front of the profiles in %v", g, win)
		}
		if n := strings.Count(strings.Join(win, "\n")+"\n", g+"\n"); n != 1 {
			t.Errorf("%s appears %d times", g, n)
		}
	}
	if i, j := first(win, "--wf-udp-out="), first(win, "--wf-raw-part="); j < i {
		t.Errorf("the capture by content comes before the ports: %v", win)
	}

	nfq, err := BuildNfqwsArgs(NfqwsCommand{Plan: plan, QueueNum: 200})
	if err != nil {
		t.Fatal(err)
	}
	j := strings.Join(nfq, " ")
	if !strings.Contains(j, "--ipcache-hostname=0 --qnum=200") {
		t.Errorf("nfqws2's line lacks the globals in front: %s", j)
	}
	if strings.Contains(j, "--wf-") {
		t.Errorf("nfqws2's line has a WinDivert option: %s", j)
	}

	// Without the game filter, the voice section and its capture are not there.
	plan, _ = PlanPreset([]byte(presetOwnLists), Selection{Own: "own.txt"})
	win, _ = BuildWinwsArgs(Command{Plan: plan})
	if first(win, "--wf-raw-part=") >= 0 {
		t.Errorf("the voice capture is there with the game filter off: %v", win)
	}
}

func TestCallsVairLua(t *testing.T) {
	if fn := CallsVairLua([]byte(presetOwnLists)); fn != "hostfakesplit_multi" {
		t.Errorf("CallsVairLua = %q, want hostfakesplit_multi", fn)
	}
	if fn := CallsVairLua([]byte("--filter-tcp=443 --lua-desync=hostfakesplit:host=x.ru --new\n")); fn != "" {
		t.Errorf("CallsVairLua = %q for a stock function", fn)
	}
	// hostfakesplit_multi reads its blob= like hostfakesplit.
	if err := CheckBlobRefs([]byte("--filter-tcp=443 --lua-desync=hostfakesplit_multi:blob=nope --new\n")); err == nil {
		t.Error("an undeclared blob of hostfakesplit_multi passed")
	}
}
