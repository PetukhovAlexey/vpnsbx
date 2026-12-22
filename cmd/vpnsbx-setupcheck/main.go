// vpnsbx-setupcheck — помощник vpnsbx-setup.exe (installer\Bundle.wxs) вокруг
// установки драйвера Windows Packet Filter. Драйвер ставится netcfg на все
// адаптеры сразу, и Windows перезапускает их: подключённый VPN обрывается,
// а его «kill switch» может закрыть сеть всего компьютера.
//
//	vpnsbx-setupcheck vpn [--ui N]  до драйвера: подключённые VPN и их программы.
//	                                Нашлись — окно «Отмена / Повторить / Продолжить»;
//	                                отмена — код 1602, установка откатывается.
//	                                N — WixBundleUILevel: окно только при 4 (полный UI).
//	vpnsbx-setupcheck reboot        после драйвера: код 3010, установщик предложит
//	                                перезагрузку.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	exitCancel = 1602 // ERROR_INSTALL_USEREXIT
	exitReboot = 3010 // ERROR_SUCCESS_REBOOT_REQUIRED
	uiFull     = 4    // BOOTSTRAPPER_DISPLAY_FULL
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "vpn":
		fs := flag.NewFlagSet("vpn", flag.ExitOnError)
		ui := fs.Int("ui", uiFull, "WixBundleUILevel")
		fs.Parse(os.Args[2:])
		os.Exit(vpnCheck(*ui >= uiFull))
	case "reboot":
		os.Exit(exitReboot)
	case "list":
		// для отладки: что найдено сейчас
		for _, s := range findVPN() {
			fmt.Println(s)
		}
	default:
		os.Exit(2)
	}
}

func vpnCheck(prompt bool) int {
	for {
		found := findVPN()
		if len(found) == 0 || !prompt {
			return 0
		}
		text := "Сейчас будет установлен сетевой драйвер Windows Packet Filter. " +
			"Windows на несколько секунд перезапустит все сетевые адаптеры: " +
			"подключённый VPN оборвётся, а его защита от утечек (kill switch) может закрыть сеть всего компьютера.\n\n" +
			"Найдено:\n  • " + strings.Join(found, "\n  • ") + "\n\n" +
			"Отключите VPN и закройте его программу, затем нажмите «Повторить».\n" +
			"«Продолжить» — установить, не отключая.\n" +
			"После установки перезагрузите компьютер."
		switch messageBox(text, "VPN-песочница: работает другой VPN",
			windows.MB_CANCELTRYCONTINUE|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2|windows.MB_TOPMOST|windows.MB_SETFOREGROUND) {
		case idTryAgain:
			continue
		case idContinue:
			return 0
		default:
			return exitCancel
		}
	}
}

const (
	idTryAgain = 10
	idContinue = 11
)

func messageBox(text, caption string, flags uint32) int32 {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(caption)
	r, _ := windows.MessageBox(0, t, c, flags)
	return r
}

// findVPN — подключённые VPN-адаптеры и запущенные программы VPN.
func findVPN() []string {
	var out []string
	for _, a := range vpnAdapters() {
		out = append(out, "адаптер «"+a+"»")
	}
	for _, p := range vpnProcesses() {
		out = append(out, "программа "+p)
	}
	return out
}

// Признаки VPN в описании или имени адаптера (в нижнем регистре).
var adapterWords = []string{
	"amnezia", "wireguard", "wintun", "tap-windows", "openvpn", "data channel offload",
	"nordlynx", "mullvad", "proton", "warp", "outline", "hiddify", "sing-tun", "v2ray", "xray",
}

const (
	ifTypePPP         = 23 // IF_TYPE_PPP: встроенный VPN Windows (и PPPoE)
	ifTypePropVirtual = 53 // IF_TYPE_PROP_VIRTUAL: Wintun, WireGuardNT, AmneziaWG
)

func vpnAdapters() []string {
	size := uint32(16 << 10)
	var buf []byte
	for range 4 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
		buf = nil
	}
	if buf == nil {
		return nil
	}
	var out []string
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp {
			continue
		}
		name := windows.UTF16PtrToString(a.FriendlyName)
		desc := windows.UTF16PtrToString(a.Description)
		low := strings.ToLower(name + " " + desc)
		vpn := a.IfType == ifTypePropVirtual ||
			(a.IfType == ifTypePPP && !strings.Contains(low, "pppoe"))
		for _, w := range adapterWords {
			vpn = vpn || strings.Contains(low, w)
		}
		if !vpn {
			continue
		}
		if desc != "" && desc != name {
			name += " (" + desc + ")"
		}
		out = append(out, name)
	}
	return out
}

// Программы VPN-клиентов (в нижнем регистре). Службы, которые работают и
// без подключения (AmneziaVPN-service, openvpnserv), не в списке: подключение
// видно по адаптеру.
var vpnExes = map[string]string{
	"amneziavpn.exe":       "AmneziaVPN",
	"amneziawg.exe":        "AmneziaWG",
	"wireguard.exe":        "WireGuard",
	"openvpn.exe":          "OpenVPN",
	"openvpn-gui.exe":      "OpenVPN GUI",
	"openvpnconnect.exe":   "OpenVPN Connect",
	"outline.exe":          "Outline",
	"hiddify.exe":          "Hiddify",
	"v2rayn.exe":           "v2rayN",
	"nekoray.exe":          "NekoRay",
	"nekobox.exe":          "NekoBox",
	"protonvpn.exe":        "Proton VPN",
	"protonvpn.client.exe": "Proton VPN",
	"nordvpn.exe":          "NordVPN",
	"mullvad vpn.exe":      "Mullvad VPN",
	"cloudflare warp.exe":  "Cloudflare WARP",
}

func vpnProcesses() []string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	seen := map[string]bool{}
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		exe := windows.UTF16ToString(e.ExeFile[:])
		if n, ok := vpnExes[strings.ToLower(exe)]; ok && !seen[n] {
			seen[n] = true
		}
	}
	var out []string
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
