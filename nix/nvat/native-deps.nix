{ pkgs, archives }:
let
  common = {
    nativeBuildInputs = with pkgs; [ perl pkg-config autoconf automake libtool ];
    dontPatchShebangs = true;
    enableParallelBuilding = true;
    doCheck = false;
    CFLAGS = "-fPIC";
    patches = [ ];
  };
  openssl = pkgs.stdenv.mkDerivation (common // {
    pname = "nvat-openssl";
    version = "3.6.4";
    src = archives.openssl;
    configurePhase = ''
      runHook preConfigure
      perl ./Configure --prefix="$out" --openssldir="$out" --libdir=lib \
        no-shared no-tests no-apps no-docs no-legacy no-engine no-dtls
      runHook postConfigure
    '';
    installTargets = [ "install_sw" "install_ssldirs" ];
  });
  libxml2 = pkgs.stdenv.mkDerivation (common // {
    pname = "nvat-libxml2";
    version = "2.15.4";
    src = archives.libxml2;
    buildInputs = [ pkgs.zlib ];
    configurePhase = ''
      runHook preConfigure
      bash ./configure --prefix="$out" --disable-shared --enable-static \
        --without-python --without-lzma --with-zlib
      runHook postConfigure
    '';
  });
  xmlsec = pkgs.stdenv.mkDerivation (common // {
    pname = "nvat-xmlsec";
    version = "1.2.39";
    src = archives.xmlsec;
    buildInputs = [ openssl libxml2 pkgs.zlib ];
    configurePhase = ''
      runHook preConfigure
      bash ./configure --prefix="$out" --disable-shared --enable-static \
        --disable-crypto-dl --with-openssl=${openssl} --with-libxml=${libxml2} \
        --without-gnutls --without-nss --without-gcrypt --with-libxslt=no \
        --disable-docs --disable-apps
      runHook postConfigure
    '';
  });
  curl = pkgs.stdenv.mkDerivation (common // {
    pname = "nvat-curl";
    version = "8.22.0";
    src = archives.curl;
    buildInputs = [ openssl pkgs.zlib ];
    configurePhase = ''
      runHook preConfigure
      bash ./configure --prefix="$out" --with-openssl=${openssl} \
        --without-libssh2 --without-nghttp2 --without-brotli --without-zstd \
        --without-libidn2 --without-librtmp --without-libpsl --disable-ldap \
        --disable-shared --enable-static --disable-docs
      runHook postConfigure
    '';
  });
in
{ inherit openssl libxml2 xmlsec curl; }
