
<?php

$servidor = "127.0.0.1";
$usuario = "root";
$contrasena = "v4ld3rramma777";
$base_datos = "campus_ciberseguro";
$puerto = 3306;

$conexion = new mysqli(
    $servidor,
    $usuario,
    $contrasena,
    $base_datos,
    $puerto
);

if ($conexion->connect_error) {
    die("Error de conexión: " . $conexion->connect_error);
}

$conexion->set_charset("utf8mb4");

?>
