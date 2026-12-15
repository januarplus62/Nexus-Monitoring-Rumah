# wilayah.tsv.gz

Indonesian administrative region codes (Kepmendagri No 300.2.2-2138 Tahun 2025): `kode<TAB>nama`, levels
provinsi (`32`), kabupaten/kota (`32.75`), kecamatan (`32.75.03`) and desa/kelurahan (`32.75.03.1001`).
The desa/kelurahan code is the `adm4` that BMKG's public forecast API expects.

Source: https://github.com/cahyadsn/wilayah (`db/wilayah.sql`, downloaded 2026-12-16), MIT License,
Copyright (c) 2017-2025 Cahya DSN. Converted to TSV (data only; nothing from the SQL file is executed).
