<?php
$pdo = new PDO("mysql:host=localhost;dbname=app", "app", getenv("DB_PASSWORD"));
$id = intval($_GET['id']);
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$id]);
$name = htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
echo "<p>" . $name . "</p>";
?>
