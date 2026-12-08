#!/bin/sh
# Build the optional packages from the pinned AArch64 SDK and install them offline.
set -eu
archive=${1:?Expected the verified OpenWrt SDK archive}
source=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/sdk" "$work/repo" "$work/root" "$work/profile"
tar --zstd -xf "$archive" -C "$work/sdk" --strip-components=1
cd "$work/sdk"
cp -R "$source" package/lite-client-xray

# Use the base commit pinned by the SDK. The base feed hosts the ca-bundle recipe.
sed -n 's#^\(src-git --root=package base \)https://git.openwrt.org/openwrt/openwrt.git\(\^[0-9a-f]*\)$#\1https://github.com/openwrt/openwrt.git\2#p' feeds.conf.default > feeds.conf
test -s feeds.conf
cat > .config <<'EOF'
CONFIG_ALL=n
CONFIG_ALL_NONSHARED=n
CONFIG_ALL_KMODS=n
CONFIG_PACKAGE_ca-bundle=m
CONFIG_PACKAGE_libgcc=y
CONFIG_PACKAGE_lite-client-xray=m
CONFIG_PACKAGE_lite-client-xray-geodata=m
EOF

build_uid=$(id -u)
if [ "$build_uid" -eq 0 ]; then
	chown -R nobody:nogroup "$work"
fi
build() {
	if [ "$build_uid" -eq 0 ]; then
		runuser -u nobody -- env "HOME=$work" "$@"
	else
		"$@"
	fi
}
build ./scripts/feeds update base
build ./scripts/feeds install ca-bundle
build make defconfig
arch=aarch64_cortex-a53
grep -Fx "CONFIG_TARGET_ARCH_PACKAGES=\"$arch\"" .config
grep -Ex 'CONFIG_PACKAGE_ca-bundle=[ym]' .config
for package in lite-client-xray lite-client-xray-geodata; do
	grep -Fx "CONFIG_PACKAGE_$package=m" .config
done
if ! build make -j2 V=s package/toolchain/compile package/ca-certificates/compile package/lite-client-xray/compile > "$work/build.log" 2>&1; then
	tail -n 140 "$work/build.log" >&2
	exit 1
fi

for name in libc libgcc1 ca-bundle lite-client-xray lite-client-xray-geodata; do
	package=$(find bin -type f -name "$name-[0-9]*.apk")
	if [ ! -f "$package" ]; then
		printf 'Expected one OpenWrt APK for %s in %s/bin.\n' "$name" "$PWD" >&2
		find bin -type f -name '*.apk' >&2
		exit 1
	fi
	cp "$package" "$work/repo/"
done
apk="$work/sdk/staging_dir/host/bin/apk"
"$apk" mkndx --allow-untrusted --output "$work/repo/packages.adb" "$work/repo/"*.apk
set -- --root "$work/root" --arch "$arch" --allow-untrusted --no-network --no-scripts --no-cache --repository "$work/repo/packages.adb"
if [ "$build_uid" -ne 0 ]; then set -- "$@" --usermode; fi
"$apk" "$@" add --initdb lite-client-xray lite-client-xray-geodata

root="$work/root"
test "$(stat -c %a "$root/etc/lite-client-xray")" = 700
test -x "$root/etc/init.d/lite-client-xray"
grep -Fx /etc/lite-client-xray/ "$root/lib/upgrade/keep.d/lite-client-xray"
test -s "$root/usr/share/lite-client-xray/geoip.dat"
test -s "$root/usr/share/lite-client-xray/geosite.dat"
cat > "$work/arm-core" <<'EOF'
#!/bin/sh
exec qemu-aarch64 "${APPLIED_XRAY:?}" "$@"
EOF
chmod 0755 "$work/arm-core"
printf '%s\n' '{"routing":{"rules":[{"domain":["geosite:private"],"outboundTag":"direct"}]},"outbounds":[{"tag":"direct","protocol":"freedom"}]}' > "$work/profile/config.json"
APPLIED_XRAY="$root/usr/libexec/lite-client-xray/xray" XRAY_LOCATION_ASSET="$root/usr/share/lite-client-xray" \
	sh "$root/usr/bin/lc-xray" --core "$work/arm-core" check --confdir "$work/profile"
