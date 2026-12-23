<?php
$items = array("apple", "pear", "plum");
foreach ($items as $i => $item) {
    echo $i . ": " . htmlspecialchars($item) . "\n";
}
?>
