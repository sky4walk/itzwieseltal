// =====================================================================
//  Sitzender Samt-Elch („zurückgelehnt“) – nach Foto vom 28.11.2026
//  Monolithische OpenSCAD-Datei, keine include/use
//  Koordinaten: X = Blickrichtung (Schnauze), Y = Tiefe, Z = oben
//  Grundmaß in mm (Originalfigur ca. 15 cm hoch), über "hoehe" skalierbar
//  Mehr Projekte: https://itzwieseltal.wordpress.com
// =====================================================================

/* [Allgemein] */
hoehe        = 150;   // Gesamthöhe bis Geweihspitze in mm
glatt        = 40;    // Kugel-Auflösung ($fn), 24 = schnell, 60 = fein
bodenplatte  = false; // runde Standplatte darunter
platte_h     = 3;
platte_r     = 55;
sitz_einsinken = 4;   // so tief wird der Elch in die Bodenebene abgesenkt und plan
                      // abgeschnitten -> waagrechte Sitzfläche + flach liegendes Bein
                      // (größer = mehr Auflagefläche, 0 = kaum Auflage)

/* [Geweih] */
geweih_laenge = 32;   // Länge der Hauptstange
geweih_r      = 3.4;  // Dicke
sprossen      = 4;    // Anzahl Sprossen je Stange
geweih_spreiz = 9;    // seitliche Spreizung (Y)

/* [Druck] */
ohne_geweih  = false; // Geweih separat drucken?
nur_geweih   = false;

$fn = glatt;
basis_hoehe = 150;    // Modellmaßstab, auf den sich alle Maße beziehen

// ---------------------------------------------------------------------
// Grundbausteine
// ---------------------------------------------------------------------
module kugel(p, r, s=[1,1,1]) {
    translate(p) scale(s) sphere(r);
}

// Weiche Kapsel zwischen zwei Punkten mit unterschiedlichen Radien
module kapsel(p1, p2, r1, r2) {
    hull() { kugel(p1, r1); kugel(p2, r2); }
}

// Kette aus Kapseln durch mehrere Punkte
module glied(pts, rs) {
    for (i = [0 : len(pts) - 2])
        kapsel(pts[i], pts[i+1], rs[i], rs[i+1]);
}

// ---------------------------------------------------------------------
// Körperteile
// ---------------------------------------------------------------------
module rumpf() {
    // Po / Sitzfläche (etwas flach gedrückt)
    kugel([0, 0, 17], 16, [1.05, 1, 0.95]);
    // Oberkörper, nach hinten gelehnt
    kapsel([0, 0, 18], [-15, 0, 72], 17.5, 14);
    // Bauch/Brust leicht nach vorn gewölbt
    kugel([-4, 0, 42], 16, [1.1, 1, 1.25]);
    // Hals
    kapsel([-16, 0, 72], [-25, 0, 100], 11.5, 10);
}

module kopf() {
    // Hinterkopf
    kugel([-27, 0, 106], 11.5);
    // Große, knubbelige Schnauze
    hull() {
        kugel([-18, 0, 105], 11);
        kugel([0, 0, 101], 14.5, [1.05, 1, 0.92]);
    }
    // Ohren (flache Löffel, leicht nach hinten/außen)
    for (s = [-1, 1])
        translate([-38, s * 9, 106])
            rotate([s * 25, -20, 0])
                scale([1.5, 0.55, 0.75]) sphere(6);
}

module geweihstange(seite) {
    basis = [-31, seite * 4, 114];
    spitze = basis + [-geweih_laenge * 0.42, seite * geweih_spreiz,
                      geweih_laenge * 0.9];
    kapsel(basis, spitze, geweih_r * 1.15, geweih_r * 0.9);
    // Sprossen abwechselnd nach vorn und hinten, nach oben gebogen
    for (i = [1 : sprossen]) {
        t = i / (sprossen + 0.5);
        p = basis + (spitze - basis) * t;
        v = (i % 2 == 1) ? 1 : -0.8;      // vorn / hinten
        l = 9.5 - i * 1.1;
        kapsel(p, p + [v * l * 0.8, seite * 1.2, l * 0.7],
               geweih_r * 0.85, geweih_r * 0.75);
    }
    // kleine Sprosse nach hinten an der Spitze
}

module geweih() {
    geweihstange(-1);
    geweihstange( 1);
}

module huf(p, r, richtung=[1,0,0]) {
    // abgerundeter Huf, leicht gestreckt
    translate(p) scale([1.25, 1, 0.9]) sphere(r);
}

module beine() {
    // Linkes Vorderbein: nach hinten abgestützt
    glied([[-12, 11, 66], [-34, 14, 32], [-52, 15, 5]], [8, 6.5, 6]);
    huf([-54, 15, 5], 7.5);

    // Rechtes Vorderbein: lässig auf dem angewinkelten Knie
    glied([[-8, -11, 68], [18, -15, 72], [44, -17, 67]], [8.5, 7, 6.5]);
    huf([47, -17, 66], 8);

    // Rechtes Hinterbein: Knie hochgezogen
    glied([[4, -9, 18], [38, -15, 60], [57, -15, 10]], [12, 9, 7]);
    huf([62, -15, 8.5 * 0.9], 8.5);     // Huf steht auf z = 0

    // Linkes Hinterbein: lang ausgestreckt, liegt waagrecht auf dem Boden
    // (Mittelpunkthöhe = Radius -> Unterseite überall genau auf z = 0)
    glied([[6, 9, 12], [35, 12, 8.5], [60, 13, 7.5]], [12, 8.5, 7.5]);
    huf([65, 13, 8.5 * 0.9], 8.5);
}

module elch_roh() {
    if (!nur_geweih) {
        rumpf();
        kopf();
        beine();
    }
    if (!ohne_geweih) geweih();
}

// ---------------------------------------------------------------------
// Zusammenbau – abgesenkt und unten plan abgeschnitten, damit Po,
// ausgestrecktes Bein und Hufe eine waagrechte Auflagefläche bilden
// ---------------------------------------------------------------------
module elch() {
    intersection() {
        translate([0, 0, -sitz_einsinken]) elch_roh();
        translate([-200, -200, 0]) cube([400, 400, 400]);
    }
}

scale(hoehe / basis_hoehe) {
    elch();
    if (bodenplatte)
        translate([0, 0, -platte_h]) cylinder(h = platte_h + 0.5, r = platte_r);
}
