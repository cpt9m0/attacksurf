<?php
// Clean PHP SAST fixture (#94): safe patterns must produce zero findings.

function sqlSafe($pdo, $id) {
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$id]);
    return $stmt->fetchAll();
}

function cmdSafe() {
    return exec("uptime");
}

function sstiSafe($twig) {
    return $twig->createTemplate("Hello")->render([]);
}

function deserSafe($raw) {
    return unserialize($raw, ['allowed_classes' => false]);
}

function pathSafe() {
    $file = basename($_GET['file']);
    return file_get_contents("/srv/data/" . $file);
}

function cryptoSafe($data) {
    return hash("sha256", $data);
}

function tlsSafe($ch) {
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
}
