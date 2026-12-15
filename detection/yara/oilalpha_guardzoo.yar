/*
    OilAlpha and GuardZoo: C2 hostname strings
    Author : Mijlad Al-Subaie (@Al7lhh223)
    Date   : 2026-12-11
    TLP    : CLEAR
    License: CC BY 4.0
    Repo   : https://github.com/screem500/oilalpha-guardzoo-tracking

    Scope. The rules match published C2 hostnames inside Android packages
    (ZIP), DEX files and compiled resource tables (resources.arsc).
    Strings inside DEX files are compressed in the APK, so scan unpacked
    content as well as the APK:

        unzip -o sample.apk -d sample_unpacked
        yara -r oilalpha_guardzoo.yar sample.apk sample_unpacked

    Builds that encode or download their C2 host at runtime will not
    match. Use the DNS rules and behaviour detection alongside.
*/

rule OilAlpha_SpyNote_C2_Hostnames
{
    meta:
        description = "Android package, DEX or resource table containing an OilAlpha C2 hostname (published in 2023 and 2024, or linked to the 2025-2026 servers)"
        author = "Mijlad Al-Subaie (@Al7lhh223)"
        date = "2026-12-11"
        reference = "https://www.recordedfuture.com/research/oilalpha-likely-pro-houthi-group-targeting-arabian-peninsula"
        reference2 = "https://www.recordedfuture.com/research/oilalpha-spyware-used-to-target-humanitarian-aid-groups"
        tlp = "CLEAR"
        license = "CC BY 4.0"
    strings:
        $h01 = "hilan77112.ddns.net" ascii wide nocase
        $h02 = "87524uyre.ddns.net" ascii wide nocase
        $h03 = "mylab123321hm.ddns.net" ascii wide nocase
        $h04 = "musicmatrix.access.ly" ascii wide nocase
        $h05 = "magtimego.servegame.com" ascii wide nocase
        $h06 = "77112hilan.ddns.net" ascii wide nocase
        $h07 = "antahomaar2022.ddns.net" ascii wide nocase
        $h08 = "djhgurjhwdskh72532.ddns.me" ascii wide nocase
        $h09 = "ndf236fgh4367h.ddns.net" ascii wide nocase
        $h10 = "6386hgdsjg8172.ddns.net" ascii wide nocase
        $h11 = "akjdaks54678sdas.ddns.net" ascii wide nocase
        $h12 = "7687ytuyt78gfg.ddns.net" ascii wide nocase
        $h13 = "dhgrshghjrsg0092102.ddns.net" ascii wide nocase
        $h14 = "hsdg763276jgkjx.ddns.net" ascii wide nocase
        $h15 = "hm712175206zh.ddns.net" ascii wide nocase
        $h16 = "yemenofoneofline.ddns.net" ascii wide nocase
        $h17 = "712175206totot.ddns.net" ascii wide nocase
        $h18 = "fackyouman123456789.ddns.net" ascii wide nocase
        $h19 = "2020anekafkark2020.ddns.net" ascii wide nocase
        $h20 = "ncbyemen2008.ddns.net" ascii wide nocase
        $h21 = "you7788mtnq.ddns.net" ascii wide nocase
        $h22 = "saudigazette2022yemen.ddns.net" ascii wide nocase
        $h23 = "bobkkfoundationyemen2022.ddns.net" ascii wide nocase
        $h24 = "moonname2022.ddns.net" ascii wide nocase
        $h25 = "saaoff33993homhl.ddns.net" ascii wide nocase
        $h26 = "hsgdjh78632.mypsx.net" ascii wide nocase
        $h27 = "bobm1jgjahsg81.ddns.net" ascii wide nocase
        $h28 = "manyouhomaar21.ddns.net" ascii wide nocase
        $h29 = "hjsdg2368gskambv.ddns.net" ascii wide nocase
        $h30 = "gomnd2873yemnenrc.ddns.net" ascii wide nocase
        $h31 = "goman239.ddns.net" ascii wide nocase
        $h32 = "abas1.ddns.net" ascii wide nocase
        $h33 = "carversion.ddns.net" ascii wide nocase
        $h34 = "ho1hm2.ddns.net" ascii wide nocase
        $h35 = "ho2hm1.ddns.net" ascii wide nocase
        $h36 = "ksrversionhid.sytes.net" ascii wide nocase
        $h37 = "nrcversion.ddns.net" ascii wide nocase
        $h38 = "nrcversionhid.sytes.net" ascii wide nocase
        $h39 = "carversionhid.sytes.net" ascii wide nocase
        $h40 = "ksrversion.ddns.net" ascii wide nocase
        $h41 = "unsversion.ddns.net" ascii wide nocase
        $h42 = "unsversionhid.sytes.net" ascii wide nocase
        $h43 = "ufufw.dynns.com" ascii wide nocase
        $h44 = "midrmversion.ddns.net" ascii wide nocase
        $h45 = "golom.dynns.com" ascii wide nocase
        $h46 = "coldrmversion.ddns.net" ascii wide nocase
        $h47 = "reportss.serveftp.com" ascii wide nocase
        $h48 = "hotrmversion.ddns.net" ascii wide nocase
        $h49 = "sh1177.ddns.net" ascii wide nocase
        $h50 = "euseus.dynns.com" ascii wide nocase
        $h51 = "cqjtzqjtsrtjcqbv.dynns.com" ascii wide nocase
        $h52 = "tjqbsrtjcqjtzqjt.access.ly" ascii wide nocase
        $h53 = "ucucw.dynns.com" ascii wide nocase
        $h54 = "ytreview.sytes.net" ascii wide nocase
        $h55 = "sfagjrshxbvw.dynns.com" ascii wide nocase
        $h56 = "ijbugvrdxesz.dynns.com" ascii wide nocase
        $h57 = "ucucw.ddns.net" ascii wide nocase
        $h58 = "wineversion.pointto.us" ascii wide nocase
        $h59 = "dssdf2344332ddsdsfd.ddns.net" ascii wide nocase
        $h60 = "ho1ho2.noip.us" ascii wide nocase
        $h61 = "qjtuqjtqjtzqjtb.access.ly" ascii wide nocase
        $h62 = "qjtuqjtqjtzqjtb.dynns.com" ascii wide nocase
        $h63 = "fytgrsfwa.mlbfan.org" ascii wide nocase
        $h64 = "fytsrsfws.nhlfan.net" ascii wide nocase
    condition:
        filesize < 50MB and (uint32(0) == 0x04034b50 or uint32(0) == 0x0a786564 or uint32(0) == 0x000c0002) and any of ($h*)
}

rule GuardZoo_C2_Hostnames
{
    meta:
        description = "Android package, DEX or resource table containing a GuardZoo C2 hostname or its DEX update path"
        author = "Mijlad Al-Subaie (@Al7lhh223)"
        date = "2026-12-11"
        reference = "https://www.lookout.com/threat-intelligence/guardzoo-houthi-android-surveillanceware"
        reference2 = "https://github.com/screem500/guardzoo-early-evidence"
        tlp = "CLEAR"
        license = "CC BY 4.0"
    strings:
        $h1 = "wwwgoogl.zapto.org" ascii wide nocase
        $h2 = "somrasdc.ddns.net" ascii wide nocase
        $p1 = "updateApp?dexfile=" ascii wide
    condition:
        filesize < 50MB and (uint32(0) == 0x04034b50 or uint32(0) == 0x0a786564 or uint32(0) == 0x000c0002) and any of them
}
