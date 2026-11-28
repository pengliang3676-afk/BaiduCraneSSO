#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

VERSION="2.6.4"
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
COMMON=(-isysroot "$SDK" -miphoneos-version-min=15.0 -fblocks -Werror=return-type -Werror=implicit-function-declaration -O2)

rm -rf build dist
mkdir -p build dist

for ARCH in arm64 arm64e; do
  echo "==> BCSSecurityd ${ARCH}"
  xcrun --sdk iphoneos clang -arch "$ARCH" "${COMMON[@]}" -fobjc-arc \
    -framework CoreFoundation -framework Security \
    -dynamiclib -install_name /var/jb/Library/MobileSubstrate/DynamicLibraries/BCSSecurityd.dylib \
    BCSSecurityd.m -o "build/BCSSecurityd_${ARCH}.dylib"

  echo "==> bcsd ${ARCH}"
  xcrun --sdk iphoneos clang -arch "$ARCH" "${COMMON[@]}" \
    bcsd.c -o "build/bcsd_${ARCH}"
done

lipo -create build/BCSSecurityd_arm64.dylib build/BCSSecurityd_arm64e.dylib \
  -output "dist/BCS${VERSION}.dylib"
lipo -create build/bcsd_arm64 build/bcsd_arm64e -output build/bcsd
cp "dist/BCS${VERSION}.dylib" build/BCSSecurityd.dylib

codesign --force --sign - --timestamp=none "dist/BCS${VERSION}.dylib"
codesign --force --sign - --timestamp=none build/BCSSecurityd.dylib
codesign --force --sign - --timestamp=none --entitlements bcsd.entitlements build/bcsd

PKG="build/package"
mkdir -p "$PKG/DEBIAN"
mkdir -p "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries"
mkdir -p "$PKG/var/jb/Library/LaunchDaemons"
mkdir -p "$PKG/var/jb/usr/libexec"
mkdir -p "$PKG/var/mobile/Media/Downloads/BCS"

cp control "$PKG/DEBIAN/control"
cp postinst "$PKG/DEBIAN/postinst"
cp postrm "$PKG/DEBIAN/postrm"
chmod 755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/postrm"
cp build/BCSSecurityd.dylib "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries/BCSSecurityd.dylib"
cp build/bcsd "$PKG/var/jb/usr/libexec/bcsd"
cp com.doubao.bcsd.plist "$PKG/var/jb/Library/LaunchDaemons/com.doubao.bcsd.plist"
chmod 755 "$PKG/var/jb/usr/libexec/bcsd"
chmod 644 "$PKG/var/jb/Library/LaunchDaemons/com.doubao.bcsd.plist"
: > "$PKG/var/mobile/Media/Downloads/BCS/.keep"
chmod 644 "$PKG/var/mobile/Media/Downloads/BCS/.keep"

mkdir -p build/deb
printf '2.0\n' > build/deb/debian-binary
COPYFILE_DISABLE=1 tar -C "$PKG/DEBIAN" -czf build/deb/control.tar.gz .
COPYFILE_DISABLE=1 tar -C "$PKG" --exclude='./DEBIAN' -czf build/deb/data.tar.gz .
(cd build/deb && ar -rc "../../dist/BCS${VERSION}.deb" debian-binary control.tar.gz data.tar.gz)

codesign --verify --strict "dist/BCS${VERSION}.dylib"
codesign --verify --strict build/bcsd
codesign -d --entitlements :- build/bcsd
lipo -info "dist/BCS${VERSION}.dylib"
lipo -info build/bcsd
otool -L "dist/BCS${VERSION}.dylib"
ar -t "dist/BCS${VERSION}.deb"
(cd dist && shasum -a 256 "BCS${VERSION}.dylib" "BCS${VERSION}.deb" > SHA256SUMS.txt)
cat dist/SHA256SUMS.txt
