#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

VERSION="1.2.0"
DYLIB_NAME="AAABaiduCraneSSO"
DEB_NAME="BaiduCraneSSO_${VERSION}_rootless.deb"

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
COMMON=(-isysroot "$SDK" -miphoneos-version-min=15.0 -fobjc-arc -fblocks -Werror=return-type -Werror=implicit-function-declaration -O2)
FRAMEWORKS=(-framework Foundation -framework Security)

mkdir -p build dist

echo "==> Compiling arm64..."
xcrun --sdk iphoneos clang -arch arm64 "${COMMON[@]}" "${FRAMEWORKS[@]}" \
  -dynamiclib -install_name /var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}.dylib \
  Tweak.m -o "build/${DYLIB_NAME}_arm64.dylib"

echo "==> Compiling arm64e..."
xcrun --sdk iphoneos clang -arch arm64e "${COMMON[@]}" "${FRAMEWORKS[@]}" \
  -dynamiclib -install_name /var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}.dylib \
  Tweak.m -o "build/${DYLIB_NAME}_arm64e.dylib"

echo "==> Lipo..."
lipo -create "build/${DYLIB_NAME}_arm64.dylib" "build/${DYLIB_NAME}_arm64e.dylib" \
  -output "dist/${DYLIB_NAME}.dylib"

echo "==> Signing..."
codesign --force --sign - --timestamp=none "dist/${DYLIB_NAME}.dylib"

echo "==> Packaging rootless deb..."
PKG="build/package"
rm -rf "$PKG"
mkdir -p "$PKG/DEBIAN"
mkdir -p "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries"
mkdir -p "$PKG/var/jb/usr/lib/TweakInject"

cp control "$PKG/DEBIAN/control"
cp "dist/${DYLIB_NAME}.dylib" "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries/"
cp "ZZBaiduCraneSSO.plist" "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}.plist"
cp "dist/${DYLIB_NAME}.dylib" "$PKG/var/jb/usr/lib/TweakInject/"
cp "ZZBaiduCraneSSO.plist" "$PKG/var/jb/usr/lib/TweakInject/${DYLIB_NAME}.plist"

mkdir -p build/deb
printf '2.0\n' > build/deb/debian-binary
COPYFILE_DISABLE=1 tar -C "$PKG/DEBIAN" -czf build/deb/control.tar.gz .
COPYFILE_DISABLE=1 tar -C "$PKG" --exclude='./DEBIAN' -czf build/deb/data.tar.gz .
(cd build/deb && ar -rc "../../dist/${DEB_NAME}" debian-binary control.tar.gz data.tar.gz)

echo ""
echo "==> Done!"
echo "  dylib: dist/${DYLIB_NAME}.dylib"
echo "  deb:   dist/${DEB_NAME}"

codesign --verify --strict "dist/${DYLIB_NAME}.dylib"
lipo -info "dist/${DYLIB_NAME}.dylib"
otool -hv "dist/${DYLIB_NAME}.dylib"
otool -L "dist/${DYLIB_NAME}.dylib"
ar -t "dist/${DEB_NAME}"
(cd dist && shasum -a 256 "${DYLIB_NAME}.dylib" "${DEB_NAME}" > SHA256SUMS.txt)
echo "SHA256:"
cat dist/SHA256SUMS.txt
