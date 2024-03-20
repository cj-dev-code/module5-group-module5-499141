<?php
// Content of database.php

require_once('/srv/www/private/config.php');
// Make a new mysqli interface connection with appropriate credentials
$mysqli = new mysqli($db_host, $db_user, $db_password, $db_name_m5);
if($mysqli->connect_errno) {
	printf("Connection Failed: %s\n", $mysqli->connect_error);
	die();}
?>