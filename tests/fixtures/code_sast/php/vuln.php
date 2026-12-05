<?php
// Intentionally vulnerable PHP SAST fixture (#94). Never executed.

function sqlVuln($conn, $id) {
    return mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
}

function cmdVuln($host) {
    return shell_exec("ping -c 1 " . $host);
}

function sstiVuln($twig, $tpl) {
    return $twig->createTemplate($tpl)->render([]);
}

function ssrfVuln() {
    $target = $_GET['url'];
    $ch = curl_init($target);
    return curl_exec($ch);
}

function deserVuln($raw) {
    return unserialize($raw);
}

function pathVuln() {
    $file = $_GET['file'];
    return file_get_contents("/srv/data/" . $file);
}

function weakCryptoVuln($data) {
    return md5($data);
}

function tlsVuln($ch) {
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
}

function debugVuln() {
    ini_set("display_errors", "1");
}
