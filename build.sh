#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

VERSION="2.6.4"
DYLIB_NAME="AAABaiduCraneSSO"
APP_INJECT="BDSAppInject_${VERSION}"
DEB_NAME="BaiduCraneSSO_${VERSION}_rootless.deb"

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
COMMON=(-isysroot "$SDK" -miphoneos-version-min=15.0 -fblocks -Werror=return-type -Werror=implicit-function-declaration -O2)
OBJC=(-fobjc-arc)
FRAMEWORKS=(-framework Foundation -framework Security)
UIKIT=(-weak_framework UIKit -weak_framework CoreImage -weak_framework Photos)

mkdir -p build dist

echo "==> Compiling arm64..."
xcrun --sdk iphoneos clang -arch arm64 "${COMMON[@]}" "${OBJC[@]}" "${FRAMEWORKS[@]}" "${UIKIT[@]}" \
  -dynamiclib -install_name /var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}.dylib \
  Tweak.m -o "build/${DYLIB_NAME}_arm64.dylib"

echo "==> Compiling arm64e..."
xcrun --sdk iphoneos clang -arch arm64e "${COMMON[@]}" "${OBJC[@]}" "${FRAMEWORKS[@]}" "${UIKIT[@]}" \
  -dynamiclib -install_name /var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}.dylib \
  Tweak.m -o "build/${DYLIB_NAME}_arm64e.dylib"

echo "==> Lipo..."
lipo -create "build/${DYLIB_NAME}_arm64.dylib" "build/${DYLIB_NAME}_arm64e.dylib" \
  -output "dist/${DYLIB_NAME}.dylib"

echo "==> Compiling TrollFools app dylib arm64..."
xcrun --sdk iphoneos clang -arch arm64 "${COMMON[@]}" "${OBJC[@]}" "${FRAMEWORKS[@]}" "${UIKIT[@]}" \
  -dynamiclib -install_name @executable_path/${APP_INJECT}.dylib \
  Tweak.m -o "build/${APP_INJECT}_arm64.dylib"

echo "==> Compiling TrollFools app dylib arm64e..."
xcrun --sdk iphoneos clang -arch arm64e "${COMMON[@]}" "${OBJC[@]}" "${FRAMEWORKS[@]}" "${UIKIT[@]}" \
  -dynamiclib -install_name @executable_path/${APP_INJECT}.dylib \
  Tweak.m -o "build/${APP_INJECT}_arm64e.dylib"

echo "==> Lipo app dylib..."
lipo -create "build/${APP_INJECT}_arm64.dylib" "build/${APP_INJECT}_arm64e.dylib" \
  -output "dist/${APP_INJECT}.dylib"

echo "==> Compiling postinst logger..."
xcrun --sdk iphoneos clang -arch arm64 "${COMMON[@]}" "${OBJC[@]}" -framework Foundation \
  LogTool.m -o "build/baiducranesso-log_arm64"
xcrun --sdk iphoneos clang -arch arm64e "${COMMON[@]}" "${OBJC[@]}" -framework Foundation \
  LogTool.m -o "build/baiducranesso-log_arm64e"
lipo -create "build/baiducranesso-log_arm64" "build/baiducranesso-log_arm64e" \
  -output "dist/baiducranesso-log"

echo "==> Signing..."
codesign --force --sign - --timestamp=none "dist/${DYLIB_NAME}.dylib"
codesign --force --sign - --timestamp=none "dist/${APP_INJECT}.dylib"
codesign --force --sign - --timestamp=none "dist/baiducranesso-log"

echo "==> Packaging rootless deb..."
PKG="build/package"
rm -rf "$PKG"
mkdir -p "$PKG/DEBIAN"
mkdir -p "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries"
mkdir -p "$PKG/var/jb/Library/BaiduCraneSSO/TrollFools"
mkdir -p "$PKG/var/jb/usr/bin"

cp control "$PKG/DEBIAN/control"
cp postinst "$PKG/DEBIAN/postinst"
cp postrm "$PKG/DEBIAN/postrm"
chmod 755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/postrm"
cp "dist/${DYLIB_NAME}.dylib" "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries/"
cp "dist/${DYLIB_NAME}.dylib" "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}Securityd.dylib"
cp "ZZBaiduCraneSSO.plist" "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}.plist"
cp "ZZBaiduCraneSSOSecurityd.plist" "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}Securityd.plist"
cp "dist/${DYLIB_NAME}.dylib" "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}Helper.dylib"
cp "ZZBaiduCraneSSOHelper.plist" "$PKG/var/jb/Library/MobileSubstrate/DynamicLibraries/${DYLIB_NAME}Helper.plist"
cp "dist/${APP_INJECT}.dylib" "$PKG/var/jb/Library/BaiduCraneSSO/TrollFools/${APP_INJECT}.dylib"
cp "dist/baiducranesso-log" "$PKG/var/jb/usr/bin/baiducranesso-log"
chmod 755 "$PKG/var/jb/usr/bin/baiducranesso-log"

mkdir -p build/deb
printf '2.0\n' > build/deb/debian-binary
COPYFILE_DISABLE=1 tar -C "$PKG/DEBIAN" -czf build/deb/control.tar.gz .
COPYFILE_DISABLE=1 tar -C "$PKG" --exclude='./DEBIAN' -czf build/deb/data.tar.gz .
(cd build/deb && ar -rc "../../dist/${DEB_NAME}" debian-binary control.tar.gz data.tar.gz)

echo ""
echo "==> Done!"
echo "  tweak: dist/${DYLIB_NAME}.dylib"
echo "  app:   dist/${APP_INJECT}.dylib"
echo "  deb:   dist/${DEB_NAME}"

codesign --verify --strict "dist/${DYLIB_NAME}.dylib"
lipo -info "dist/${DYLIB_NAME}.dylib"
otool -hv "dist/${DYLIB_NAME}.dylib"
otool -L "dist/${DYLIB_NAME}.dylib"
ar -t "dist/${DEB_NAME}"
(cd dist && shasum -a 256 "${DYLIB_NAME}.dylib" "${APP_INJECT}.dylib" "${DEB_NAME}" > SHA256SUMS.txt)
echo "SHA256:"
cat dist/SHA256SUMS.txt
