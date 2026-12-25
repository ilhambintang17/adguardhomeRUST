package main

import (
	"context"
	"io"
	"log/slog"
	"os/user"
	_ "unsafe" // For go:linkname.

	_ "github.com/AdguardTeam/AdGuardHome/internal/aghos"
	_ "github.com/AdguardTeam/AdGuardHome/internal/version"
	_ "github.com/AdguardTeam/golibs/netutil/arp"
)

//go:linkname parsePSOutput github.com/AdguardTeam/AdGuardHome/internal/aghos.parsePSOutput
func parsePSOutput(r io.Reader, cmdName string, ignore []int) (largest, instNum int, err error)

//go:linkname isOpenWrt github.com/AdguardTeam/golibs/netutil/arp.isOpenWrt
func isOpenWrt(ctx context.Context, l *slog.Logger, rootPath string) (ok bool)

//go:linkname findUsername os/user.findUsername
func findUsername(name string, r io.Reader) (u *user.User, err error)

//go:linkname findGroupName os/user.findGroupName
func findGroupName(name string, r io.Reader) (g *user.Group, err error)

//go:linkname versionChannel github.com/AdguardTeam/AdGuardHome/internal/version.channel
var versionChannel string

//go:linkname versionGOARM github.com/AdguardTeam/AdGuardHome/internal/version.goarm
var versionGOARM string

//go:linkname versionGOMIPS github.com/AdguardTeam/AdGuardHome/internal/version.gomips
var versionGOMIPS string

//go:linkname versionVersion github.com/AdguardTeam/AdGuardHome/internal/version.version
var versionVersion string

//go:linkname versionCommitTime github.com/AdguardTeam/AdGuardHome/internal/version.committime
var versionCommitTime string
