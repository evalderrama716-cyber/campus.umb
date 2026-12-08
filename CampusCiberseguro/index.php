<?php
session_start();
require_once "conexion.php";

if (empty($_SESSION["token"])) {
    $_SESSION["token"] = bin2hex(random_bytes(32));
}

function limpiar($dato) {
    return htmlspecialchars($dato ?? "", ENT_QUOTES, "UTF-8");
}

function validarToken() {
    return hash_equals($_SESSION["token"] ?? "", $_POST["token"] ?? "");
}

/* ANALIZADOR DE ENLACES */
function analizarEnlace($url) {

    $resultado = [
        "nivel" => "bajo",
        "titulo" => "Sin señales sospechosas importantes",
        "detalles" => [],
        "puntuacion" => 0
    ];

    $url = trim($url);

    if (!filter_var($url, FILTER_VALIDATE_URL)) {
        return [
            "nivel" => "error",
            "titulo" => "La dirección no es válida",
            "detalles" => ["Escribe una dirección completa, por ejemplo: https://ejemplo.com"],
            "puntuacion" => 0
        ];
    }

    $partes = parse_url($url);

    if (!$partes || !isset($partes["host"])) {
        return [
            "nivel" => "error",
            "titulo" => "No se pudo analizar el enlace",
            "detalles" => ["Comprueba que la dirección esté escrita correctamente."],
            "puntuacion" => 0
        ];
    }

    $esquema = strtolower($partes["scheme"] ?? "");
    $dominio = strtolower($partes["host"]);

    if (!in_array($esquema, ["http", "https"])) {
        return [
            "nivel" => "error",
            "titulo" => "Protocolo no permitido",
            "detalles" => ["Solo se permiten direcciones HTTP y HTTPS."],
            "puntuacion" => 0
        ];
    }

    $puntos = 0;

    if ($esquema === "http") {
        $puntos++;
        $resultado["detalles"][] = "El enlace no utiliza HTTPS.";
    }

    if (filter_var($dominio, FILTER_VALIDATE_IP)) {
        $puntos += 2;
        $resultado["detalles"][] = "La dirección utiliza una IP en lugar de un dominio.";
    }

    if (strpos($dominio, "xn--") !== false) {
        $puntos += 2;
        $resultado["detalles"][] = "El dominio utiliza caracteres codificados.";
    }

    if (isset($partes["user"])) {
        $puntos += 2;
        $resultado["detalles"][] = "La dirección contiene información de usuario.";
    }

    $acortadores = [
        "bit.ly", "tinyurl.com", "t.co", "cutt.ly",
        "is.gd", "rb.gy", "shorturl.at"
    ];

    if (in_array($dominio, $acortadores, true)) {
        $puntos += 2;
        $resultado["detalles"][] = "Se detectó un acortador de enlaces.";
    }

    $palabrasSospechosas = [
        "login", "verify", "verification", "password",
        "secure", "account", "bank", "update", "confirm"
    ];

    $textoUrl = strtolower($url);

    foreach ($palabrasSospechosas as $palabra) {
        if (strpos($textoUrl, $palabra) !== false) {
            $puntos++;
            $resultado["detalles"][] = "Contiene una palabra potencialmente sensible: " . $palabra . ".";
            break;
        }
    }

    if (strlen($url) > 150) {
        $puntos++;
        $resultado["detalles"][] = "La dirección es inusualmente larga.";
    }

    if (substr_count($dominio, "-") >= 3) {
        $puntos++;
        $resultado["detalles"][] = "El dominio contiene varios guiones.";
    }

    $resultado["puntuacion"] = $puntos;

    if ($puntos >= 4) {
        $resultado["nivel"] = "alto";
        $resultado["titulo"] = "Se detectaron varias señales de riesgo";
    } elseif ($puntos >= 2) {
        $resultado["nivel"] = "medio";
        $resultado["titulo"] = "El enlace requiere precaución";
    } else {
        $resultado["nivel"] = "bajo";
        $resultado["titulo"] = "Pocas señales sospechosas detectadas";
    }

    if (empty($resultado["detalles"])) {
        $resultado["detalles"][] = "No se encontraron indicadores sospechosos en las comprobaciones básicas.";
    }

    return $resultado;
}

/* VARIABLES */
$mensaje = "";
$tipo_mensaje = "";
$vista = $_GET["vista"] ?? "login";
$seccion = $_GET["seccion"] ?? "inicio";
$resultadoEscaner = null;
$urlAnalizada = "";
$tipoReporte = "";
$descripcionReporte = "";

/* CERRAR SESIÓN */
if (isset($_POST["cerrar_sesion"])) {

    if (validarToken()) {
        session_destroy();
        header("Location: index.php");
        exit;
    }
}

/* REGISTRO */
if (isset($_POST["registrar"])) {

    if (!validarToken()) {

        $mensaje = "La solicitud no es válida. Recarga la página.";
        $tipo_mensaje = "error";

    } else {

        $nombre = trim($_POST["nombre"] ?? "");
        $matricula = trim($_POST["matricula"] ?? "");
        $correo = trim($_POST["correo"] ?? "");
        $contrasena = $_POST["contrasena"] ?? "";
        $confirmar = $_POST["confirmar"] ?? "";

        if ($nombre === "" || $matricula === "" || $correo === "" || $contrasena === "") {
            $mensaje = "Completa todos los campos.";
            $tipo_mensaje = "error";

        } elseif (!filter_var($correo, FILTER_VALIDATE_EMAIL)) {
            $mensaje = "Escribe un correo electrónico válido.";
            $tipo_mensaje = "error";

        } elseif (strlen($contrasena) < 8) {
            $mensaje = "La contraseña debe tener mínimo 8 caracteres.";
            $tipo_mensaje = "error";

        } elseif ($contrasena !== $confirmar) {
            $mensaje = "Las contraseñas no coinciden.";
            $tipo_mensaje = "error";

        } else {

            $hash = password_hash($contrasena, PASSWORD_DEFAULT);

            $sql = "INSERT INTO usuarios (nombre, matricula, correo, contrasena, rol)
                    VALUES (?, ?, ?, ?, 'alumno')";

            $stmt = $conexion->prepare($sql);
            $stmt->bind_param("ssss", $nombre, $matricula, $correo, $hash);

            if ($stmt->execute()) {
                $mensaje = "¡Cuenta creada correctamente! Ahora puedes iniciar sesión.";
                $tipo_mensaje = "exito";
                $vista = "login";
            } else {
                $mensaje = ($stmt->errno == 1062)
                    ? "Esa matrícula o correo ya está registrado."
                    : "No se pudo crear la cuenta.";
                $tipo_mensaje = "error";
            }

            $stmt->close();
        }
    }
}

/* INICIAR SESIÓN */
if (isset($_POST["iniciar"])) {

    if (!validarToken()) {

        $mensaje = "La solicitud no es válida. Recarga la página.";
        $tipo_mensaje = "error";

    } else {

        $identificador = trim($_POST["identificador"] ?? "");
        $contrasena = $_POST["contrasena"] ?? "";

        $sql = "SELECT id, nombre, correo, contrasena, rol
                FROM usuarios
                WHERE correo = ? OR matricula = ?
                LIMIT 1";

        $stmt = $conexion->prepare($sql);
        $stmt->bind_param("ss", $identificador, $identificador);
        $stmt->execute();
        $stmt->bind_result($id, $nombre, $correo, $hash, $rol);

        if ($stmt->fetch() && password_verify($contrasena, $hash)) {

            session_regenerate_id(true);

            $_SESSION["usuario_id"] = $id;
            $_SESSION["usuario_nombre"] = $nombre;
            $_SESSION["usuario_correo"] = $correo;
            $_SESSION["usuario_rol"] = $rol;

            header("Location: index.php");
            exit;

        } else {
            $mensaje = "Matrícula, correo o contraseña incorrectos.";
            $tipo_mensaje = "error";
        }

        $stmt->close();
    }
}

/* ANALIZAR ENLACE */
if (isset($_POST["analizar"]) && isset($_SESSION["usuario_id"])) {

    if (!validarToken()) {

        $resultadoEscaner = [
            "nivel" => "error",
            "titulo" => "Solicitud no válida",
            "detalles" => ["Recarga la página e inténtalo nuevamente."],
            "puntuacion" => 0
        ];

    } else {

        $urlAnalizada = trim($_POST["url"] ?? "");

        if ($urlAnalizada === "") {
            $resultadoEscaner = [
                "nivel" => "error",
                "titulo" => "Escribe un enlace",
                "detalles" => ["Necesitas ingresar una dirección para analizarla."],
                "puntuacion" => 0
            ];
        } else {
            $resultadoEscaner = analizarEnlace($urlAnalizada);
        }
    }

    $seccion = "escanner";
}

/* CREAR REPORTE */
if (isset($_POST["crear_reporte"]) && isset($_SESSION["usuario_id"])) {

    $seccion = "reportes";

    if (!validarToken()) {

        $mensaje = "La solicitud no es válida. Recarga la página.";
        $tipo_mensaje = "error";

    } else {

        $tipoReporte = trim($_POST["tipo"] ?? "");
        $descripcionReporte = trim($_POST["descripcion"] ?? "");

        $tiposPermitidos = [
            "Phishing",
            "Robo o acceso no autorizado a cuenta",
            "Virus o archivo sospechoso",
            "Suplantación de identidad",
            "Otro"
        ];

        if (!in_array($tipoReporte, $tiposPermitidos, true)) {
            $mensaje = "Selecciona un tipo de incidente válido.";
            $tipo_mensaje = "error";

        } elseif (strlen($descripcionReporte) < 10) {
            $mensaje = "Describe el incidente con al menos 10 caracteres.";
            $tipo_mensaje = "error";

        } elseif (strlen($descripcionReporte) > 3000) {
            $mensaje = "La descripción no puede superar los 3000 caracteres.";
            $tipo_mensaje = "error";

        } else {

            $usuarioId = (int)$_SESSION["usuario_id"];

            $stmt = $conexion->prepare(
                "INSERT INTO reportes (usuario_id, tipo, descripcion)
                 VALUES (?, ?, ?)"
            );

            $stmt->bind_param("iss", $usuarioId, $tipoReporte, $descripcionReporte);

            if ($stmt->execute()) {
                $mensaje = "¡Reporte enviado correctamente!";
                $tipo_mensaje = "exito";
                $tipoReporte = "";
                $descripcionReporte = "";
            } else {
                $mensaje = "No se pudo guardar el reporte.";
                $tipo_mensaje = "error";
            }

            $stmt->close();
        }
    }
}

/* PUBLICAR ALERTA */
if (isset($_POST["publicar_alerta"]) && isset($_SESSION["usuario_id"])) {

    $seccion = "alertas";

    if (($_SESSION["usuario_rol"] ?? "") !== "admin") {

        $mensaje = "No tienes permisos para publicar alertas.";
        $tipo_mensaje = "error";

    } elseif (!validarToken()) {

        $mensaje = "La solicitud no es válida.";
        $tipo_mensaje = "error";

    } else {

        $tituloAlerta = trim($_POST["titulo"] ?? "");
        $descripcionAlerta = trim($_POST["descripcion"] ?? "");
        $nivelAlerta = $_POST["nivel"] ?? "";

        if ($tituloAlerta === "" || $descripcionAlerta === "") {
            $mensaje = "Completa todos los campos.";
            $tipo_mensaje = "error";

        } elseif (strlen($tituloAlerta) > 150 || strlen($descripcionAlerta) > 5000) {
            $mensaje = "El título o la descripción son demasiado largos.";
            $tipo_mensaje = "error";

        } elseif (!in_array($nivelAlerta, ["bajo", "medio", "alto"], true)) {
            $mensaje = "Selecciona un nivel de riesgo válido.";
            $tipo_mensaje = "error";

        } else {

            $stmt = $conexion->prepare(
                "INSERT INTO alertas (titulo, descripcion, nivel)
                 VALUES (?, ?, ?)"
            );

            $stmt->bind_param("sss", $tituloAlerta, $descripcionAlerta, $nivelAlerta);

            if ($stmt->execute()) {
                $mensaje = "¡Alerta publicada correctamente!";
                $tipo_mensaje = "exito";
            } else {
                $mensaje = "No se pudo publicar la alerta.";
                $tipo_mensaje = "error";
            }

            $stmt->close();
        }
    }
}

/* PUBLICAR CURSO */
if (isset($_POST["publicar_curso"]) && isset($_SESSION["usuario_id"])) {

    $seccion = "aprendizaje";

    if (($_SESSION["usuario_rol"] ?? "") !== "admin") {

        $mensaje = "No tienes permisos para publicar cursos.";
        $tipo_mensaje = "error";

    } elseif (!validarToken()) {

        $mensaje = "La solicitud no es válida.";
        $tipo_mensaje = "error";

    } else {

        $tituloCurso = trim($_POST["titulo"] ?? "");
        $descripcionCurso = trim($_POST["descripcion"] ?? "");
        $contenidoCurso = trim($_POST["contenido"] ?? "");

        if ($tituloCurso === "" || $descripcionCurso === "" || $contenidoCurso === "") {
            $mensaje = "Completa todos los campos.";
            $tipo_mensaje = "error";

        } elseif (strlen($tituloCurso) > 150 || strlen($descripcionCurso) > 3000 || strlen($contenidoCurso) > 10000) {
            $mensaje = "Uno de los campos supera el límite permitido.";
            $tipo_mensaje = "error";

        } else {

            $stmt = $conexion->prepare(
                "INSERT INTO cursos (titulo, descripcion, contenido)
                 VALUES (?, ?, ?)"
            );

            $stmt->bind_param("sss", $tituloCurso, $descripcionCurso, $contenidoCurso);

            if ($stmt->execute()) {
                $mensaje = "¡Curso publicado correctamente!";
                $tipo_mensaje = "exito";
            } else {
                $mensaje = "No se pudo publicar el curso.";
                $tipo_mensaje = "error";
            }

            $stmt->close();
        }
    }
}

/* CREAR EVALUACIÓN */
/* ELIMINAR ALERTA */
if (isset($_POST["eliminar_alerta"]) && isset($_SESSION["usuario_id"])) {

    $seccion = "alertas";

    if (($_SESSION["usuario_rol"] ?? "") !== "admin") {
        $mensaje = "No tienes permisos para eliminar alertas.";
        $tipo_mensaje = "error";

    } elseif (!validarToken()) {
        $mensaje = "Solicitud no válida.";
        $tipo_mensaje = "error";

    } else {

        $id = (int)($_POST["id_alerta"] ?? 0);

        $stmt = $conexion->prepare("DELETE FROM alertas WHERE id = ?");
        $stmt->bind_param("i", $id);

        if ($stmt->execute() && $stmt->affected_rows > 0) {
            $mensaje = "¡Alerta eliminada correctamente!";
            $tipo_mensaje = "exito";
        } else {
            $mensaje = "No se pudo eliminar la alerta.";
            $tipo_mensaje = "error";
        }

        $stmt->close();
    }
}

/* ELIMINAR CURSO */
if (isset($_POST["eliminar_curso"]) && isset($_SESSION["usuario_id"])) {

    $seccion = "aprendizaje";

    if (($_SESSION["usuario_rol"] ?? "") !== "admin") {
        $mensaje = "No tienes permisos para eliminar cursos.";
        $tipo_mensaje = "error";

    } elseif (!validarToken()) {
        $mensaje = "Solicitud no válida.";
        $tipo_mensaje = "error";

    } else {

        $id = (int)($_POST["id_curso"] ?? 0);

        $stmt = $conexion->prepare("DELETE FROM cursos WHERE id = ?");
        $stmt->bind_param("i", $id);

        if ($stmt->execute() && $stmt->affected_rows > 0) {
            $mensaje = "¡Curso eliminado correctamente!";
            $tipo_mensaje = "exito";
        } else {
            $mensaje = "No se pudo eliminar el curso.";
            $tipo_mensaje = "error";
        }

        $stmt->close();
    }
}
if (isset($_POST["crear_evaluacion"]) && isset($_SESSION["usuario_id"])) {

    $seccion = "evaluaciones";

    if (($_SESSION["usuario_rol"] ?? "") !== "admin") {

        $mensaje = "No tienes permisos para crear evaluaciones.";
        $tipo_mensaje = "error";

    } elseif (!validarToken()) {

        $mensaje = "La solicitud no es válida.";
        $tipo_mensaje = "error";

    } else {

        $tituloEval = trim($_POST["titulo"] ?? "");
        $descripcionEval = trim($_POST["descripcion"] ?? "");
        $preguntasEval = $_POST["preguntas"] ?? [];

        if (
            $tituloEval === "" ||
            $descripcionEval === "" ||
            strlen($tituloEval) > 150 ||
            strlen($descripcionEval) > 3000 ||
            !is_array($preguntasEval) ||
            count($preguntasEval) < 1 ||
            count($preguntasEval) > 30
        ) {

            $mensaje = "Completa los datos y agrega entre 1 y 30 preguntas.";
            $tipo_mensaje = "error";

        } else {

            $valido = true;

            foreach ($preguntasEval as $pregunta) {

                if (!is_array($pregunta)) {
                    $valido = false;
                    break;
                }

                $textoPregunta = trim($pregunta["texto"] ?? "");
                $opcionesPregunta = $pregunta["opciones"] ?? [];
                $correcta = (string)($pregunta["correcta"] ?? "");

                if (
                    $textoPregunta === "" ||
                    strlen($textoPregunta) > 1000 ||
                    !is_array($opcionesPregunta) ||
                    count($opcionesPregunta) !== 4 ||
                    !in_array($correcta, ["0", "1", "2", "3"], true)
                ) {
                    $valido = false;
                    break;
                }

                foreach ([0, 1, 2, 3] as $indice) {
                    if (
                        !isset($opcionesPregunta[$indice]) ||
                        trim($opcionesPregunta[$indice]) === "" ||
                        strlen(trim($opcionesPregunta[$indice])) > 500
                    ) {
                        $valido = false;
                        break 2;
                    }
                }
            }

            if (!$valido) {

                $mensaje = "Cada pregunta necesita cuatro opciones y una respuesta correcta.";
                $tipo_mensaje = "error";

            } else {

                try {

                    $conexion->begin_transaction();

                    $stmt = $conexion->prepare(
                        "INSERT INTO evaluaciones (titulo, descripcion)
                         VALUES (?, ?)"
                    );

                    $stmt->bind_param("ss", $tituloEval, $descripcionEval);
                    $stmt->execute();

                    $evaluacionId = $conexion->insert_id;
                    $stmt->close();

                    foreach ($preguntasEval as $pregunta) {

                        $textoPregunta = trim($pregunta["texto"]);

                        $stmt = $conexion->prepare(
                            "INSERT INTO preguntas (evaluacion_id, pregunta)
                             VALUES (?, ?)"
                        );

                        $stmt->bind_param("is", $evaluacionId, $textoPregunta);
                        $stmt->execute();

                        $preguntaId = $conexion->insert_id;
                        $stmt->close();

                        foreach ([0, 1, 2, 3] as $indice) {

                            $textoOpcion = trim($pregunta["opciones"][$indice]);
                            $esCorrecta = ((string)$indice === (string)$pregunta["correcta"]) ? 1 : 0;

                            $stmt = $conexion->prepare(
                                "INSERT INTO opciones (pregunta_id, texto, es_correcta)
                                 VALUES (?, ?, ?)"
                            );

                            $stmt->bind_param("isi", $preguntaId, $textoOpcion, $esCorrecta);
                            $stmt->execute();
                            $stmt->close();
                        }
                    }

                    $conexion->commit();

                    $mensaje = "¡Evaluación creada correctamente!";
                    $tipo_mensaje = "exito";

                } catch (Throwable $e) {

                    $conexion->rollback();

                    $mensaje = "No se pudo crear la evaluación. Revisa la estructura de las tablas.";
                    $tipo_mensaje = "error";
                }
            }
        }
    }
}


/* RESPONDER EVALUACIÓN */
if (isset($_POST["responder_evaluacion"]) && isset($_SESSION["usuario_id"])) {

    $seccion = "evaluaciones";

    try {

        if (!validarToken()) {
            throw new Exception("La solicitud no es válida. Recarga la página.");
        }

        $evaluacionId = (int)($_POST["evaluacion_id"] ?? 0);
        $usuarioId = (int)$_SESSION["usuario_id"];
        $respuestas = $_POST["respuestas"] ?? [];

        if ($evaluacionId <= 0 || !is_array($respuestas)) {
            throw new Exception("Los datos enviados no son válidos.");
        }

        /* COMPROBAR QUE LA EVALUACIÓN EXISTE */
        $stmt = $conexion->prepare(
            "SELECT id FROM evaluaciones WHERE id = ? LIMIT 1"
        );

        if (!$stmt) {
            throw new Exception("Error al consultar la evaluación: " . $conexion->error);
        }

        $stmt->bind_param("i", $evaluacionId);
        $stmt->execute();
        $stmt->store_result();

        if ($stmt->num_rows === 0) {
            $stmt->close();
            throw new Exception("La evaluación seleccionada no existe.");
        }

        $stmt->close();

        /* CONSULTAR PREGUNTAS */
        $stmt = $conexion->prepare(
            "SELECT id FROM preguntas
             WHERE evaluacion_id = ?
             ORDER BY id ASC"
        );

        if (!$stmt) {
            throw new Exception("Error al consultar preguntas: " . $conexion->error);
        }

        $stmt->bind_param("i", $evaluacionId);

        if (!$stmt->execute()) {
            throw new Exception("Error al ejecutar consulta: " . $stmt->error);
        }

        $stmt->bind_result($idPregunta);

        $preguntasIds = [];

        while ($stmt->fetch()) {
            $preguntasIds[] = (int)$idPregunta;
        }

        $stmt->close();

        $total = count($preguntasIds);
        $aciertos = 0;

        if ($total === 0) {
            throw new Exception("Esta evaluación todavía no tiene preguntas.");
        }

        if (count($respuestas) !== $total) {
            throw new Exception("Debes contestar todas las preguntas.");
        }

        /* COMPROBAR CADA RESPUESTA */
        foreach ($preguntasIds as $idPregunta) {

            if (!isset($respuestas[$idPregunta])) {
                throw new Exception("Falta contestar una pregunta.");
            }

            $opcionId = (int)$respuestas[$idPregunta];

            if ($opcionId <= 0) {
                throw new Exception("Selecciona una respuesta válida.");
            }

            $stmt = $conexion->prepare(
                "SELECT es_correcta
                 FROM opciones
                 WHERE id = ?
                 AND pregunta_id = ?
                 LIMIT 1"
            );

            if (!$stmt) {
                throw new Exception("Error al consultar opciones: " . $conexion->error);
            }

            $stmt->bind_param("ii", $opcionId, $idPregunta);

            if (!$stmt->execute()) {
                throw new Exception("Error al comprobar respuesta: " . $stmt->error);
            }

            $stmt->bind_result($esCorrecta);

            if (!$stmt->fetch()) {
                $stmt->close();
                throw new Exception("Una respuesta seleccionada no es válida.");
            }

            if ((int)$esCorrecta === 1) {
                $aciertos++;
            }

            $stmt->close();
        }

        /* CALCULAR CALIFICACIÓN */
        $calificacion = round(($aciertos / $total) * 100, 2);

        /* GUARDAR RESULTADO */
        $stmt = $conexion->prepare(
            "INSERT INTO resultados
            (evaluacion_id, usuario_id, aciertos, total, calificacion)
            VALUES (?, ?, ?, ?, ?)"
        );

        if (!$stmt) {
            throw new Exception("Error al preparar el guardado: " . $conexion->error);
        }

        $stmt->bind_param(
            "iiiid",
            $evaluacionId,
            $usuarioId,
            $aciertos,
            $total,
            $calificacion
        );

        if (!$stmt->execute()) {
            throw new Exception("Error al guardar resultado: " . $stmt->error);
        }

        $stmt->close();

        $mensaje = "¡Evaluación terminada! Obtuviste " .
            number_format($calificacion, 2) .
            "% (" . $aciertos . " de " . $total . " respuestas correctas).";

        $tipo_mensaje = "exito";

    } catch (Throwable $e) {

        $mensaje = $e->getMessage();
        $tipo_mensaje = "error";
    }
}


$logueado = isset($_SESSION["usuario_id"]);

?>

<!DOCTYPE html>
<html lang="es">

<head>

<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Campus Ciberseguro UMB</title>

<style>
.logo-umb {
    width: 180px;
    height: auto;
    object-fit: contain;
    display: block;
    margin-bottom: 15px;
}
* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    font-family: Arial, sans-serif;

    background-image:
        linear-gradient(rgba(7, 28, 22, 0.55), rgba(7, 28, 22, 0.65)),
        url("img/ues lerma.jpg");

    background-size: cover;
    background-position: center;
    background-attachment: fixed;
    background-repeat: no-repeat;

    color: white;
    min-height: 100vh;
}
    background-size: cover;
    background-position: center;
    background-attachment: fixed;
    background-repeat: no-repeat;

    color: white;
    min-height: 100vh;
}
a {
    text-decoration: none;
}

.contenedor-acceso {
    min-height: 100vh;
    display: flex;
    justify-content: center;
    align-items: center;
    padding: 25px;
}

.acceso {
    width: 100%;
    max-width: 450px;
    background: #10382d;
    border: 1px solid #17694e;
    border-radius: 16px;
    padding: 35px;
    box-shadow: 0 10px 35px #0005;
}

.logo {
    text-align: center;
    color: #35d69b;
    font-size: 23px;
    font-weight: bold;
    line-height: 1.5;
    margin-bottom: 25px;
}

.acceso h1 {
    text-align: center;
    margin-bottom: 10px;
}

.descripcion {
    text-align: center;
    color: #b9d4c8;
    margin-bottom: 25px;
    line-height: 1.5;
}

label {
    display: block;
    margin: 15px 0 7px;
    color: #d1e5dc;
    font-size: 14px;
}

input,
select,
textarea {
    width: 100%;
    padding: 13px;
    border: 1px solid #286c53;
    border-radius: 8px;
    background: #071c16;
    color: white;
    outline: none;
    font-family: Arial, sans-serif;
}

input:focus,
select:focus,
textarea:focus {
    border-color: #35d69b;
}

textarea {
    resize: vertical;
    min-height: 130px;
    line-height: 1.5;
}

select option {
    background: #071c16;
    color: white;
}

.boton {
    display: block;
    width: 100%;
    border: none;
    padding: 14px;
    border-radius: 8px;
    background: #18a873;
    color: white;
    font-size: 16px;
    font-weight: bold;
    cursor: pointer;
    margin-top: 23px;
}

.boton:hover {
    background: #24c58a;
}

.enlace {
    display: block;
    text-align: center;
    margin-top: 22px;
    color: #35d69b;
}

.mensaje {
    padding: 13px;
    border-radius: 8px;
    margin-bottom: 18px;
    text-align: center;
    line-height: 1.4;
}

.exito {
    background: #145c3c;
    color: #a9ffd2;
}

.error {
    background: #702c2c;
    color: #ffd0d0;
}

/* PANEL */

.layout {
    display: flex;
    min-height: 100vh;
}
/* OCULTAR MENÚ LATERAL SOLAMENTE EN INICIO */

.inicio-sin-menu .sidebar {
    display: none;
}

.inicio-sin-menu .main {
    width: 100%;
    padding: 40px;
}
.sidebar {
    width: 250px;
    background: #052b22;
    padding: 25px 18px;
    border-right: 1px solid #17694e;
}

.logo-panel {
    color: #35d69b;
    font-size: 19px;
    font-weight: bold;
    margin-bottom: 45px;
    line-height: 1.5;
}

.menu a {
    display: block;
    color: #c9ded5;
    padding: 15px;
    margin-bottom: 8px;
    border-radius: 8px;
}

.menu a:hover,
.menu a.activo {
    background: #126b4d;
    color: white;
}

.main {
    flex: 1;
    padding: 30px;
    overflow: hidden;
}

.topbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 15px;
    flex-wrap: wrap;
    margin-bottom: 35px;
}

.usuario {
    color: #35d69b;
}

.bienvenida {
    background: linear-gradient(120deg, #07543d, #10382d);
    padding: 45px;
    border-radius: 15px;
    border: 1px solid #187c59;
    margin-bottom: 30px;
}

.bienvenida small {
    color: #72e9b7;
    font-weight: bold;
}

.bienvenida h1 {
    font-size: 35px;
    margin: 15px 0;
}

.bienvenida p {
    color: #d1e5dc;
    line-height: 1.7;
    max-width: 650px;
}

.titulo {
    margin: 35px 0 20px;
    color: #35d69b;
}

.tarjetas {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 18px;
}

.tarjeta {
    background: #10382d;
    border: 1px solid #17694e;
    border-radius: 12px;
    padding: 25px;
    transition: .2s;
}

.tarjeta:hover {
    transform: translateY(-4px);
    border-color: #35d69b;
}

.tarjeta h3 {
    color: #35d69b;
    margin-bottom: 12px;
}

.tarjeta p {
    color: #c9ded5;
    line-height: 1.5;
    font-size: 14px;
}

.icono {
    font-size: 32px;
    margin-bottom: 15px;
}

.estado {
    margin-top: 30px;
    background: #10382d;
    border-radius: 12px;
    padding: 22px;
    border: 1px solid #17694e;
}

.estado span {
    color: #35d69b;
}

.cerrar {
    background: #702c2c;
    color: white;
    border: none;
    padding: 11px 16px;
    border-radius: 8px;
    cursor: pointer;
    margin-left: 10px;
}

.panel-escaner,
.panel-reportes,
.panel-alertas,
.panel-aprendizaje {
    background: #10382d;
    border: 1px solid #17694e;
    padding: 30px;
    border-radius: 15px;
    max-width: 1000px;
    margin-bottom: 25px;
}

.panel-escaner h1,
.panel-reportes h1,
.panel-alertas h1,
.panel-aprendizaje h1 {
    color: #35d69b;
    margin-bottom: 15px;
}

.panel-escaner p,
.panel-reportes > p,
.panel-alertas p,
.panel-aprendizaje p {
    color: #c9ded5;
    line-height: 1.6;
}

.panel-escaner input {
    margin-top: 10px;
}

.resultado {
    padding: 22px;
    border-radius: 12px;
    margin-top: 25px;
    line-height: 1.7;
}

.resultado h2 {
    margin-bottom: 10px;
}

.resultado ul {
    margin: 15px 0 0 20px;
}

.nivel-bajo {
    background: #145c3c;
    border: 1px solid #35d69b;
}

.nivel-medio {
    background: #66501a;
    border: 1px solid #e5bb43;
}

.nivel-alto,
.nivel-error {
    background: #702c2c;
    border: 1px solid #e56b6b;
}

.aviso {
    color: #f1d68a !important;
    margin-top: 20px;
    font-size: 13px;
}

.volver {
    display: inline-block;
    background: #17694e;
    color: white;
    padding: 12px 18px;
    border-radius: 8px;
    margin-bottom: 25px;
}

.volver:hover {
    background: #18a873;
}

.ayuda-reporte {
    background: #052b22;
    border-left: 4px solid #35d69b;
    padding: 15px;
    border-radius: 6px;
    color: #c9ded5;
    margin: 20px 0;
    line-height: 1.5;
}

.tabla-contenedor {
    overflow-x: auto;
    margin-top: 20px;
}

.tabla-reportes {
    width: 100%;
    border-collapse: collapse;
    min-width: 550px;
}

.tabla-reportes th,
.tabla-reportes td {
    padding: 14px;
    border-bottom: 1px solid #286c53;
    text-align: left;
    vertical-align: top;
}

.tabla-reportes th {
    color: #35d69b;
    background: #052b22;
}

.tabla-reportes td {
    color: #d1e5dc;
    line-height: 1.5;
}

.etiqueta {
    display: inline-block;
    padding: 6px 10px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: bold;
}

.pendiente {
    background: #66501a;
    color: #ffe69b;
}

.en_revision {
    background: #174d70;
    color: #a9dcff;
}

.resuelto {
    background: #145c3c;
    color: #a9ffd2;
}

.sin-reportes,
.sin-alertas {
    background: #052b22;
    border: 1px solid #17694e;
    border-radius: 10px;
    padding: 25px;
    text-align: center;
    color: #c9ded5;
    margin-top: 15px;
}

.alerta {
    background: #10382d;
    border: 1px solid #286c53;
    border-left: 5px solid #35d69b;
    border-radius: 12px;
    padding: 22px;
    margin-bottom: 18px;
}

.alerta h2 {
    color: white;
    margin-bottom: 12px;
    font-size: 21px;
}

.alerta p {
    color: #d1e5dc;
    line-height: 1.7;
    margin-top: 12px;
    overflow-wrap: anywhere;
}

.alerta-bajo {
    border-left-color: #35d69b;
}

.alerta-medio {
    border-left-color: #e5bb43;
}

.alerta-alto {
    border-left-color: #e56b6b;
}

.nivel-alerta {
    display: inline-block;
    padding: 7px 12px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: bold;
}

.etiqueta-bajo {
    background: #145c3c;
    color: #a9ffd2;
}

.etiqueta-medio {
    background: #66501a;
    color: #ffe69b;
}

.etiqueta-alto {
    background: #702c2c;
    color: #ffd0d0;
}

.fecha-alerta,
.fecha-curso {
    display: block;
    color: #8eafa0;
    font-size: 12px;
    margin-top: 18px;
}

.curso {
    background: #10382d;
    border: 1px solid #286c53;
    border-radius: 12px;
    padding: 25px;
    margin-bottom: 20px;
    max-width: 1000px;
}

.curso h2 {
    color: #35d69b;
    margin-bottom: 12px;
}

.curso p {
    color: #d1e5dc;
    line-height: 1.7;
    margin-bottom: 15px;
    overflow-wrap: anywhere;
}

.contenido-curso {
    background: #052b22;
    border-radius: 8px;
    padding: 20px;
    color: #d1e5dc;
    line-height: 1.8;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
}

.opcion-evaluacion {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px;
    margin-top: 8px;
    background: #10382d;
    border-radius: 7px;
}

.opcion-evaluacion input {
    width: auto;
}

footer {
    color: #8eafa0;
    text-align: center;
    padding: 30px 0 10px;
    font-size: 13px;
}

@media(max-width: 750px) {

    .layout {
        flex-direction: column;
    }

    .sidebar {
        width: 100%;
    }

    .logo-panel {
        margin-bottom: 15px;
    }

    .menu {
        display: flex;
        flex-wrap: wrap;
    }

    .menu a {
        padding: 10px;
        font-size: 13px;
    }

    .main {
        padding: 18px;
    }

    .bienvenida {
        padding: 25px;
    }

    .bienvenida h1 {
        font-size: 27px;
    }

    .panel-reportes,
    .panel-escaner,
    .panel-alertas,
    .panel-aprendizaje {
        padding: 20px;
    }
}

</style>

</head>

<body>

<?php if (!$logueado): ?>

<div class="contenedor-acceso">

    <div class="acceso">

        <div class="logo">
            🐦 CAMPUS<br>CIBERSEGURO UMB
        </div>

        <?php if ($vista === "registro"): ?>

            <h1>Crear cuenta</h1>

            <p class="descripcion">
                Regístrate para ingresar a la plataforma universitaria.
            </p>

            <?php if ($mensaje !== ""): ?>
                <div class="mensaje <?php echo limpiar($tipo_mensaje); ?>">
                    <?php echo limpiar($mensaje); ?>
                </div>
            <?php endif; ?>

            <form method="POST" action="index.php?vista=registro">

                <input type="hidden" name="token" value="<?php echo limpiar($_SESSION["token"]); ?>">

                <label>Nombre completo</label>
                <input type="text" name="nombre" required maxlength="100">

                <label>Matrícula</label>
                <input type="text" name="matricula" required maxlength="30">

                <label>Correo electrónico</label>
                <input type="email" name="correo" required maxlength="150">

                <label>Contraseña</label>
                <input type="password" name="contrasena" required minlength="8">

                <label>Confirmar contraseña</label>
                <input type="password" name="confirmar" required minlength="8">

                <button class="boton" type="submit" name="registrar">
                    Crear mi cuenta
                </button>

            </form>

            <a class="enlace" href="index.php">
                Ya tengo una cuenta · Iniciar sesión
            </a>

        <?php else: ?>

            <h1>Bienvenido</h1>

            <p class="descripcion">
                Ingresa a Campus Ciberseguro UMB.
            </p>

            <?php if ($mensaje !== ""): ?>
                <div class="mensaje <?php echo limpiar($tipo_mensaje); ?>">
                    <?php echo limpiar($mensaje); ?>
                </div>
            <?php endif; ?>

            <form method="POST" action="index.php">

                <input type="hidden" name="token" value="<?php echo limpiar($_SESSION["token"]); ?>">

                <label>Correo electrónico o matrícula</label>
                <input type="text" name="identificador" required>

                <label>Contraseña</label>
                <input type="password" name="contrasena" required>

                <button class="boton" type="submit" name="iniciar">
                    Iniciar sesión
                </button>

            </form>

            <a class="enlace" href="index.php?vista=registro">
                ¿No tienes cuenta? Crear una cuenta
            </a>

        <?php endif; ?>

    </div>

</div>

<?php else: ?>

<div class="layout <?php echo $seccion === 'inicio' ? 'inicio-sin-menu' : ''; ?>">

    <aside class="sidebar">

        <div class="logo-panel">
            🐦 CAMPUS<br>
            CIBERSEGURO UMB
        </div>

        <nav class="menu">

            <a href="index.php" class="<?php echo $seccion === 'inicio' ? 'activo' : ''; ?>">
                🏠 Inicio
            </a>

            <a href="index.php?seccion=escanner" class="<?php echo $seccion === 'escanner' ? 'activo' : ''; ?>">
                🔍 Escáner de enlaces
            </a>

            <a href="index.php?seccion=alertas" class="<?php echo $seccion === 'alertas' ? 'activo' : ''; ?>">
                🚨 Alertas
            </a>

            <a href="index.php?seccion=reportes" class="<?php echo $seccion === 'reportes' ? 'activo' : ''; ?>">
                📋 Reportes
            </a>

            <a href="index.php?seccion=aprendizaje" class="<?php echo $seccion === 'aprendizaje' ? 'activo' : ''; ?>">
                📚 Aprendizaje
            </a>

            <a href="index.php?seccion=evaluaciones" class="<?php echo $seccion === 'evaluaciones' ? 'activo' : ''; ?>">
                📝 Evaluaciones
            </a>
            <?php if (($_SESSION["usuario_rol"] ?? "") === "admin"): ?>

    <a href="index.php?seccion=resultados"
       class="<?php echo $seccion === 'resultados' ? 'activo' : ''; ?>">
        🏆 Resultados de alumnos
    </a>

<?php endif; ?>

        </nav>

    </aside>

    <main class="main">

        <div class="topbar">

            <h2>
                <?php
                if ($seccion === "escanner") {
                    echo "Escáner de enlaces";
                } elseif ($seccion === "reportes") {
                    echo "Reportes de incidentes";
                } elseif ($seccion === "alertas") {
                    echo "Alertas de seguridad";
                } elseif ($seccion === "aprendizaje") {
                    echo "Centro de aprendizaje";
                } elseif ($seccion === "evaluaciones") {
                    echo "Evaluaciones";
                    } elseif ($seccion === "resultados") {
    echo "Resultados de alumnos";
                } else {
                   echo '<img src="img/bkjr6e-umb.avif" alt="Logotipo UMB" class="logo-umb">';
                }
                ?>
            </h2>

            <div>

                <span class="usuario">
                    👤 <?php echo limpiar($_SESSION["usuario_nombre"]); ?>
                </span>

                <form method="POST" style="display:inline;">

                    <input type="hidden" name="token" value="<?php echo limpiar($_SESSION["token"]); ?>">

                    <button class="cerrar" type="submit" name="cerrar_sesion">
                        Salir
                    </button>

                </form>

            </div>

        </div>

        <?php if ($seccion === "escanner"): ?>

            <a class="volver" href="index.php">← Volver al inicio</a>

            <section class="panel-escaner">

                <h1>🔍 Escáner de enlaces</h1>

                <p>
                    Analiza una dirección web para identificar características
                    que podrían representar un riesgo para tu seguridad.
                </p>

                <form method="POST" action="index.php?seccion=escanner">

                    <input type="hidden" name="token" value="<?php echo limpiar($_SESSION["token"]); ?>">

                    <label>Pega aquí el enlace que deseas analizar:</label>

                    <input
                        type="url"
                        name="url"
                        placeholder="https://ejemplo.com"
                        value="<?php echo limpiar($urlAnalizada); ?>"
                        required
                    >

                    <button class="boton" type="submit" name="analizar">
                        🔎 Analizar enlace
                    </button>

                </form>

                <?php if ($resultadoEscaner !== null): ?>

                    <div class="resultado nivel-<?php echo limpiar($resultadoEscaner["nivel"]); ?>">

                        <h2>
                            <?php
                            if ($resultadoEscaner["nivel"] === "bajo") {
                                echo "🟢 ";
                            } elseif ($resultadoEscaner["nivel"] === "medio") {
                                echo "🟡 ";
                            } else {
                                echo "🔴 ";
                            }

                            echo limpiar($resultadoEscaner["titulo"]);
                            ?>
                        </h2>

                        <p>
                            Indicadores detectados:
                            <?php echo (int)$resultadoEscaner["puntuacion"]; ?>
                        </p>

                        <ul>
                            <?php foreach ($resultadoEscaner["detalles"] as $detalle): ?>
                                <li><?php echo limpiar($detalle); ?></li>
                            <?php endforeach; ?>
                        </ul>

                    </div>

                <?php endif; ?>

                <p class="aviso">
                    ⚠️ Este análisis es orientativo. No visita la página ni
                    consulta bases de datos de amenazas. Un resultado de
                    riesgo bajo no garantiza que el enlace sea seguro.
                </p>

            </section>

        <?php elseif ($seccion === "reportes"): ?>

            <a class="volver" href="index.php">← Volver al inicio</a>

            <section class="panel-reportes">

                <h1>📋 Reportar un incidente</h1>

                <p>
                    ¿Encontraste una amenaza digital o tuviste algún problema
                    de seguridad? Utiliza este formulario para informar lo sucedido.
                </p>

                <?php if ($mensaje !== ""): ?>
                    <div class="mensaje <?php echo limpiar($tipo_mensaje); ?>">
                        <?php echo limpiar($mensaje); ?>
                    </div>
                <?php endif; ?>

                <div class="ayuda-reporte">
                    🛡️ <strong>Importante:</strong>
                    Describe lo sucedido sin compartir contraseñas,
                    códigos de verificación ni información bancaria.
                </div>

                <form method="POST" action="index.php?seccion=reportes">

                    <input type="hidden" name="token" value="<?php echo limpiar($_SESSION["token"]); ?>">

                    <label>Tipo de incidente</label>

                    <select name="tipo" required>
                        <option value="">Selecciona una opción</option>

                        <?php
                        $opcionesReporte = [
                            "Phishing",
                            "Robo o acceso no autorizado a cuenta",
                            "Virus o archivo sospechoso",
                            "Suplantación de identidad",
                            "Otro"
                        ];

                        foreach ($opcionesReporte as $opcion):
                        ?>

                            <option value="<?php echo limpiar($opcion); ?>" <?php echo $tipoReporte === $opcion ? "selected" : ""; ?>>
                                <?php echo limpiar($opcion); ?>
                            </option>

                        <?php endforeach; ?>

                    </select>

                    <label>Descripción del incidente</label>

                    <textarea
                        name="descripcion"
                        placeholder="Explica qué sucedió, cuándo ocurrió y cómo identificaste el problema..."
                        maxlength="3000"
                        required
                    ><?php echo limpiar($descripcionReporte); ?></textarea>

                    <button class="boton" type="submit" name="crear_reporte">
                        📤 Enviar reporte
                    </button>

                </form>

            </section>

            <section class="panel-reportes">

                <h1>📁 Mis reportes</h1>

                <p>Consulta los incidentes que has enviado y su estado actual.</p>

                <?php

                $usuarioId = (int)$_SESSION["usuario_id"];

                $stmt = $conexion->prepare(
                    "SELECT id, tipo, descripcion, estado, fecha
                     FROM reportes
                     WHERE usuario_id = ?
                     ORDER BY fecha DESC
                     LIMIT 20"
                );

                $stmt->bind_param("i", $usuarioId);
                $stmt->execute();

                $stmt->bind_result(
                    $idReporte,
                    $tipoGuardado,
                    $descripcionGuardada,
                    $estadoReporte,
                    $fechaReporte
                );

                $hayReportes = false;

                ?>

                <div class="tabla-contenedor">

                    <table class="tabla-reportes">

                        <thead>
                            <tr>
                                <th>Tipo de incidente</th>
                                <th>Descripción</th>
                                <th>Estado</th>
                                <th>Fecha</th>
                            </tr>
                        </thead>

                        <tbody>

                            <?php while ($stmt->fetch()): ?>

                                <?php
                                $hayReportes = true;

                                if ($estadoReporte === "pendiente") {
                                    $estadoTexto = "Pendiente";
                                } elseif ($estadoReporte === "en_revision") {
                                    $estadoTexto = "En revisión";
                                } else {
                                    $estadoTexto = "Resuelto";
                                }
                                ?>

                                <tr>
                                    <td><?php echo limpiar($tipoGuardado); ?></td>
                                    <td><?php echo nl2br(limpiar($descripcionGuardada)); ?></td>
                                    <td>
                                        <span class="etiqueta <?php echo limpiar($estadoReporte); ?>">
                                            <?php echo limpiar($estadoTexto); ?>
                                        </span>
                                    </td>
                                    <td><?php echo limpiar($fechaReporte); ?></td>
                                </tr>

                            <?php endwhile; ?>

                        </tbody>

                    </table>

                </div>

                <?php $stmt->close(); ?>

                <?php if (!$hayReportes): ?>
                    <div class="sin-reportes">
                        Todavía no has enviado ningún reporte.
                    </div>
                <?php endif; ?>

            </section>

        <?php elseif ($seccion === "alertas"): ?>

            <a class="volver" href="index.php">← Volver al inicio</a>

            <?php if ($mensaje !== ""): ?>
                <div class="mensaje <?php echo limpiar($tipo_mensaje); ?>">
                    <?php echo limpiar($mensaje); ?>
                </div>
            <?php endif; ?>

            <?php if (($_SESSION["usuario_rol"] ?? "") === "admin"): ?>

                <section class="panel-alertas">

                    <h1>➕ Publicar nueva alerta</h1>

                    <p>Comparte avisos importantes sobre amenazas digitales con la comunidad universitaria.</p>

                    <form method="POST" action="index.php?seccion=alertas">

                        <input type="hidden" name="token" value="<?php echo limpiar($_SESSION["token"]); ?>">

                        <label>Título de la alerta</label>
                        <input type="text" name="titulo" maxlength="150" required>

                        <label>Descripción de la alerta</label>
                        <textarea name="descripcion" maxlength="5000" required></textarea>

                        <label>Nivel de riesgo</label>

                        <select name="nivel" required>
                            <option value="">Selecciona el nivel</option>
                            <option value="bajo">🟢 Bajo</option>
                            <option value="medio">🟡 Medio</option>
                            <option value="alto">🔴 Alto</option>
                        </select>

                        <button class="boton" type="submit" name="publicar_alerta">
                            📢 Publicar alerta
                        </button>

                    </form>

                </section>

            <?php endif; ?>

            <section class="panel-alertas">

                <h1>🚨 Alertas de seguridad</h1>

                <p>Consulta los avisos publicados para mantenerte informado sobre amenazas y riesgos.</p>

                <?php

                $stmt = $conexion->prepare(
                    "SELECT id, titulo, descripcion, nivel, fecha
                     FROM alertas
                     ORDER BY fecha DESC
                     LIMIT 50"
                );

                $stmt->execute();

                $stmt->bind_result(
                    $idAlerta,
                    $tituloGuardado,
                    $descripcionGuardada,
                    $nivelGuardado,
                    $fechaGuardada
                );

                $hayAlertas = false;

                ?>

                <?php while ($stmt->fetch()): ?>

                    <?php
                    $hayAlertas = true;

                    if ($nivelGuardado === "bajo") {
                        $textoNivel = "🟢 Riesgo bajo";
                    } elseif ($nivelGuardado === "medio") {
                        $textoNivel = "🟡 Riesgo medio";
                    } else {
                        $textoNivel = "🔴 Riesgo alto";
                    }
                    ?>

                    <article class="alerta alerta-<?php echo limpiar($nivelGuardado); ?>">

                        <span class="nivel-alerta etiqueta-<?php echo limpiar($nivelGuardado); ?>">
                            <?php echo limpiar($textoNivel); ?>
                        </span>

                        <h2 style="margin-top:15px;">
                            <?php echo limpiar($tituloGuardado); ?>
                        </h2>

                        <p><?php echo nl2br(limpiar($descripcionGuardada)); ?></p>

                        <span class="fecha-alerta">
                            📅 Publicado: <?php echo limpiar($fechaGuardada); ?>
                        </span>
<?php if (($_SESSION["usuario_rol"] ?? "") === "admin"): ?>

    <form method="POST" action="index.php?seccion=alertas"
          onsubmit="return confirm('¿Seguro que deseas eliminar esta alerta?');">

        <input type="hidden" name="token"
               value="<?php echo limpiar($_SESSION["token"]); ?>">

        <input type="hidden" name="id_alerta"
               value="<?php echo (int)$idAlerta; ?>">

        <button type="submit" name="eliminar_alerta" class="cerrar">
            🗑️ Eliminar alerta
        </button>

    </form>

<?php endif; ?>
                    </article>

                <?php endwhile; ?>

                <?php $stmt->close(); ?>

                <?php if (!$hayAlertas): ?>
                    <div class="sin-alertas">
                        <h3>📭 No hay alertas publicadas</h3>
                        <p style="margin-top:10px;">Cuando se publiquen nuevos avisos aparecerán aquí.</p>
                    </div>
                <?php endif; ?>

            </section>

        <?php elseif ($seccion === "aprendizaje"): ?>

            <a class="volver" href="index.php">← Volver al inicio</a>

            <?php if ($mensaje !== ""): ?>
                <div class="mensaje <?php echo limpiar($tipo_mensaje); ?>">
                    <?php echo limpiar($mensaje); ?>
                </div>
            <?php endif; ?>

            <?php if (($_SESSION["usuario_rol"] ?? "") === "admin"): ?>

                <section class="panel-aprendizaje">

                    <h1>➕ Publicar nuevo curso</h1>

                    <p>Comparte conocimientos y materiales de ciberseguridad.</p>

                    <form method="POST" action="index.php?seccion=aprendizaje">

                        <input type="hidden" name="token" value="<?php echo limpiar($_SESSION["token"]); ?>">

                        <label>Título del curso</label>
                        <input type="text" name="titulo" maxlength="150" required>

                        <label>Descripción del curso</label>
                        <textarea name="descripcion" maxlength="3000" required></textarea>

                        <label>Contenido de la lección</label>
                        <textarea name="contenido" maxlength="10000" required></textarea>

                        <button class="boton" type="submit" name="publicar_curso">
                            📚 Publicar curso
                        </button>

                    </form>

                </section>

            <?php endif; ?>

            <section class="panel-aprendizaje">

                <h1>📚 Centro de aprendizaje</h1>

                <p>
                    Aprende a proteger tu información, identificar amenazas
                    digitales y navegar de manera segura por Internet.
                </p>

            </section>

            <?php

            $stmt = $conexion->prepare(
                "SELECT id, titulo, descripcion, contenido, fecha
                 FROM cursos
                 ORDER BY fecha DESC"
            );

            $stmt->execute();

            $stmt->bind_result(
                $idCurso,
                $tituloCursoGuardado,
                $descripcionCursoGuardada,
                $contenidoCursoGuardado,
                $fechaCurso
            );

            $cursos = [];

            while ($stmt->fetch()) {
                $cursos[] = [
    "id" => $idCurso,
    "titulo" => $tituloCursoGuardado,
                    "descripcion" => $descripcionCursoGuardada,
                    "contenido" => $contenidoCursoGuardado,
                    "fecha" => $fechaCurso
                ];
            }

            $stmt->close();

            ?>

            <?php if (count($cursos) > 0): ?>

                <?php foreach ($cursos as $curso): ?>

                    <article class="curso">

                        <h2>📖 <?php echo limpiar($curso["titulo"]); ?></h2>

                        <p><?php echo nl2br(limpiar($curso["descripcion"])); ?></p>

                        <div class="contenido-curso">
                            <?php echo limpiar($curso["contenido"]); ?>
                        </div>

                        <span class="fecha-curso">
                            📅 Publicado: <?php echo limpiar($curso["fecha"]); ?>
                        </span>
                        <?php if (($_SESSION["usuario_rol"] ?? "") === "admin"): ?>

    <form method="POST" action="index.php?seccion=aprendizaje"
          onsubmit="return confirm('¿Seguro que deseas eliminar este aprendizaje?');">

        <input type="hidden" name="token"
               value="<?php echo limpiar($_SESSION["token"]); ?>">

        <input type="hidden" name="id_curso"
               value="<?php echo (int)$curso["id"]; ?>">

        <button type="submit" name="eliminar_curso" class="cerrar">
            🗑️ Eliminar aprendizaje
        </button>

    </form>

<?php endif; ?>

                    </article>

                <?php endforeach; ?>

            <?php else: ?>

                <div class="sin-alertas">
                    <h3>📭 Todavía no hay cursos disponibles.</h3>
                    <p style="margin-top:10px;">Pronto encontrarás contenido de ciberseguridad aquí.</p>
                </div>

            <?php endif; ?>

        <?php elseif ($seccion === "evaluaciones"): ?>

            <a class="volver" href="index.php">← Volver al inicio</a>

            <?php if ($mensaje !== ""): ?>
                <div class="mensaje <?php echo limpiar($tipo_mensaje); ?>">
                    <?php echo limpiar($mensaje); ?>
                </div>
            <?php endif; ?>

            <?php if (($_SESSION["usuario_rol"] ?? "") === "admin"): ?>

                <section class="panel-aprendizaje">

                    <h1>➕ Crear evaluación</h1>

                    <p>
                        Crea cuestionarios de ciberseguridad para que los
                        estudiantes puedan poner a prueba sus conocimientos.
                    </p>

                    <form method="POST" action="index.php?seccion=evaluaciones">

                        <input type="hidden" name="token" value="<?php echo limpiar($_SESSION["token"]); ?>">

                        <label>Título de la evaluación</label>
                        <input type="text" name="titulo" maxlength="150" required>

                        <label>Descripción</label>
                        <textarea name="descripcion" maxlength="3000" required></textarea>

                        <div id="contenedorPreguntas"></div>

                        <button type="button" class="boton" onclick="agregarPregunta()">
                            ➕ Agregar pregunta
                        </button>

                        <button type="submit" name="crear_evaluacion" class="boton">
                            📚 Publicar evaluación
                        </button>

                    </form>

                </section>

                <script>
                let numeroPreguntas = 0;

                function agregarPregunta() {

                    const contenedor = document.getElementById("contenedorPreguntas");
                    const numero = numeroPreguntas++;

                    const bloque = document.createElement("div");
                    bloque.className = "curso";

                    bloque.innerHTML = `
                        <h2>Pregunta ${numero + 1}</h2>

                        <label>Escribe la pregunta</label>
                        <input type="text"
                            name="preguntas[${numero}][texto]"
                            maxlength="1000"
                            required>

                        ${[0,1,2,3].map(i => `
                            <label>Opción ${i + 1}</label>
                            <input type="text"
                                name="preguntas[${numero}][opciones][${i}]"
                                maxlength="500"
                                required>
                        `).join("")}

                        <label>Selecciona la respuesta correcta</label>

                        <select name="preguntas[${numero}][correcta]" required>
                            <option value="">Selecciona una opción</option>
                            <option value="0">Opción 1</option>
                            <option value="1">Opción 2</option>
                            <option value="2">Opción 3</option>
                            <option value="3">Opción 4</option>
                        </select>

                        <button type="button" class="cerrar"
                            onclick="this.parentElement.remove()">
                            Eliminar pregunta
                        </button>
                    `;

                    contenedor.appendChild(bloque);
                }

                agregarPregunta();
                </script>

            <?php endif; ?>

            <section class="panel-aprendizaje">

                <h1>📝 Evaluaciones disponibles</h1>

                <p>
                    Responde las evaluaciones y comprueba cuánto sabes
                    sobre ciberseguridad.
                </p>

            </section>

            <?php

            $stmt = $conexion->prepare(
                "SELECT id, titulo, descripcion
                 FROM evaluaciones
                 ORDER BY id DESC"
            );

            $stmt->execute();

            $stmt->bind_result($idEval, $tituloEval, $descripcionEval);

            $evaluaciones = [];

            while ($stmt->fetch()) {
                $evaluaciones[] = [
                    "id" => $idEval,
                    "titulo" => $tituloEval,
                    "descripcion" => $descripcionEval
                ];
            }

            $stmt->close();

            ?>

            <?php if (count($evaluaciones) > 0): ?>

                <?php foreach ($evaluaciones as $evaluacion): ?>

                    <article class="curso">

                        <h2>📝 <?php echo limpiar($evaluacion["titulo"]); ?></h2>

                        <p><?php echo limpiar($evaluacion["descripcion"]); ?></p>

                        <?php

                        $evaluacionActual = (int)$evaluacion["id"];

                        $stmtPreguntas = $conexion->prepare(
                            "SELECT id, pregunta
                             FROM preguntas
                             WHERE evaluacion_id = ?
                             ORDER BY id ASC"
                        );

                        $stmtPreguntas->bind_param("i", $evaluacionActual);
                        $stmtPreguntas->execute();

                        $stmtPreguntas->bind_result($idPreguntaVista, $textoPreguntaVista);

                        $preguntasVista = [];

                        while ($stmtPreguntas->fetch()) {
                            $preguntasVista[] = [
                                "id" => $idPreguntaVista,
                                "texto" => $textoPreguntaVista
                            ];
                        }

                        $stmtPreguntas->close();

                        ?>

                        <?php if (count($preguntasVista) > 0): ?>

                            <form method="POST" action="index.php?seccion=evaluaciones">

                                <input type="hidden" name="token" value="<?php echo limpiar($_SESSION["token"]); ?>">

                                <input type="hidden" name="evaluacion_id" value="<?php echo $evaluacionActual; ?>">

                                <?php foreach ($preguntasVista as $preguntaVista): ?>

                                    <?php
                                    $preguntaActual = (int)$preguntaVista["id"];

                                    $stmtOpciones = $conexion->prepare(
                                        "SELECT id, texto
                                         FROM opciones
                                         WHERE pregunta_id = ?
                                         ORDER BY id ASC"
                                    );

                                    $stmtOpciones->bind_param("i", $preguntaActual);
                                    $stmtOpciones->execute();

                                    $stmtOpciones->bind_result($idOpcionVista, $textoOpcionVista);

                                    $opcionesVista = [];

                                    while ($stmtOpciones->fetch()) {
                                        $opcionesVista[] = [
                                            "id" => $idOpcionVista,
                                            "texto" => $textoOpcionVista
                                        ];
                                    }

                                    $stmtOpciones->close();
                                    ?>

                                    <div class="contenido-curso" style="margin-top:20px;">

                                        <h3>
                                            <?php echo limpiar($preguntaVista["texto"]); ?>
                                        </h3>

                                        <?php foreach ($opcionesVista as $opcionVista): ?>

                                            <label class="opcion-evaluacion">

                                                <input
                                                    type="radio"
                                                    name="respuestas[<?php echo $preguntaActual; ?>]"
                                                    value="<?php echo (int)$opcionVista["id"]; ?>"
                                                    required
                                                >

                                                <?php echo limpiar($opcionVista["texto"]); ?>

                                            </label>

                                        <?php endforeach; ?>

                                    </div>

                                <?php endforeach; ?>

                                <button class="boton" type="submit" name="responder_evaluacion">
                                    📤 Enviar respuestas
                                </button>

                            </form>

                        <?php else: ?>

                            <p>Esta evaluación todavía no tiene preguntas.</p>

                        <?php endif; ?>

                    </article>

                <?php endforeach; ?>

            <?php else: ?>

                <div class="sin-alertas">
                    <h3>📭 No hay evaluaciones disponibles.</h3>
                    <p style="margin-top:10px;">
                        Pronto encontrarás evaluaciones para poner a prueba tus conocimientos.
                    </p>
                </div>

            <?php endif; ?>

            <section class="panel-aprendizaje">

                <h1>🏆 Mis resultados</h1>

                <?php

                $usuarioActual = (int)$_SESSION["usuario_id"];

                $stmt = $conexion->prepare(
                    "SELECT e.titulo, r.aciertos, r.total, r.calificacion, r.fecha
                     FROM resultados r
                     INNER JOIN evaluaciones e ON e.id = r.evaluacion_id
                     WHERE r.usuario_id = ?
                     ORDER BY r.fecha DESC
                     LIMIT 20"
                );

                $stmt->bind_param("i", $usuarioActual);
                $stmt->execute();

                $stmt->bind_result(
                    $tituloResultado,
                    $aciertosResultado,
                    $totalResultado,
                    $calificacionResultado,
                    $fechaResultado
                );

                $resultados = [];

                while ($stmt->fetch()) {
                    $resultados[] = [
                        "titulo" => $tituloResultado,
                        "aciertos" => $aciertosResultado,
                        "total" => $totalResultado,
                        "calificacion" => $calificacionResultado,
                        "fecha" => $fechaResultado
                    ];
                }

                $stmt->close();

                ?>

                <?php if (count($resultados) > 0): ?>

                    <div class="tabla-contenedor">

                        <table class="tabla-reportes">

                            <thead>
                                <tr>
                                    <th>Evaluación</th>
                                    <th>Aciertos</th>
                                    <th>Calificación</th>
                                    <th>Fecha</th>
                                </tr>
                            </thead>

                            <tbody>

                                <?php foreach ($resultados as $resultado): ?>

                                    <tr>

                                        <td><?php echo limpiar($resultado["titulo"]); ?></td>

                                        <td>
                                            <?php echo (int)$resultado["aciertos"]; ?>
                                            / <?php echo (int)$resultado["total"]; ?>
                                        </td>

                                        <td>
                                            <?php echo number_format((float)$resultado["calificacion"], 2); ?>%
                                        </td>

                                        <td><?php echo limpiar($resultado["fecha"]); ?></td>

                                    </tr>

                                <?php endforeach; ?>

                            </tbody>

                        </table>

                    </div>

                <?php else: ?>

                    <div class="sin-alertas">
                        Todavía no has contestado ninguna evaluación.
                    </div>

                <?php endif; ?>

            </section>
            <?php elseif ($seccion === "resultados"): ?>

    <?php if (($_SESSION["usuario_rol"] ?? "") !== "admin"): ?>

        <div class="mensaje error">
            No tienes permisos para consultar esta sección.
        </div>

    <?php else: ?>

        <a class="volver" href="index.php">← Volver al inicio</a>

        <section class="panel-aprendizaje">

            <h1>🏆 Resultados de los estudiantes</h1>

            <p>
                Consulta las calificaciones de los alumnos que han respondido
                las evaluaciones de Campus Ciberseguro.
            </p>

            <?php

            $stmt = $conexion->prepare(
                "SELECT
                    u.nombre,
                    u.matricula,
                    e.titulo,
                    r.aciertos,
                    r.total,
                    r.calificacion,
                    r.fecha
                 FROM resultados r
                 INNER JOIN usuarios u ON u.id = r.usuario_id
                 INNER JOIN evaluaciones e ON e.id = r.evaluacion_id
                 ORDER BY r.fecha DESC"
            );

            $stmt->execute();

            $stmt->bind_result(
                $nombreAlumno,
                $matriculaAlumno,
                $tituloEvaluacion,
                $aciertosAlumno,
                $totalAlumno,
                $calificacionAlumno,
                $fechaAlumno
            );

            $listaResultados = [];

            while ($stmt->fetch()) {
                $listaResultados[] = [
                    "nombre" => $nombreAlumno,
                    "matricula" => $matriculaAlumno,
                    "evaluacion" => $tituloEvaluacion,
                    "aciertos" => $aciertosAlumno,
                    "total" => $totalAlumno,
                    "calificacion" => $calificacionAlumno,
                    "fecha" => $fechaAlumno
                ];
            }

            $stmt->close();

            ?>

            <?php if (count($listaResultados) > 0): ?>

                <div class="tabla-contenedor">

                    <table class="tabla-reportes">

                        <thead>
                            <tr>
                                <th>Alumno</th>
                                <th>Matrícula</th>
                                <th>Evaluación</th>
                                <th>Aciertos</th>
                                <th>Calificación</th>
                                <th>Fecha</th>
                            </tr>
                        </thead>

                        <tbody>

                            <?php foreach ($listaResultados as $r): ?>

                                <tr>
                                    <td><?php echo limpiar($r["nombre"]); ?></td>

                                    <td><?php echo limpiar($r["matricula"]); ?></td>

                                    <td><?php echo limpiar($r["evaluacion"]); ?></td>

                                    <td>
                                        <?php echo (int)$r["aciertos"]; ?>
                                        / <?php echo (int)$r["total"]; ?>
                                    </td>

                                    <td>
                                        <strong>
                                            <?php echo number_format((float)$r["calificacion"], 2); ?>%
                                        </strong>
                                    </td>

                                    <td><?php echo limpiar($r["fecha"]); ?></td>
                                </tr>

                            <?php endforeach; ?>

                        </tbody>

                    </table>

                </div>

            <?php else: ?>

                <div class="sin-alertas">
                    Todavía no hay resultados registrados.
                </div>

            <?php endif; ?>

        </section>

    <?php endif; ?>

        <?php elseif ($seccion === "inicio"): ?>

            <section class="bienvenida">

                <small>UNIVERSIDAD MEXIQUENSE DEL BICENTENARIO</small>

                <h1>¡Bienvenido a Campus Ciberseguro!</h1>

                <p>
                    Tu espacio digital para aprender, prevenir y
                    protegerte de las amenazas en Internet.
                    La seguridad de nuestra comunidad comienza contigo.
                </p>

            </section>

            <h2 class="titulo">Herramientas de ciberseguridad</h2>

            <section class="tarjetas">

                <a href="index.php?seccion=escanner" class="tarjeta">
                    <div class="icono">🔍</div>
                    <h3>Escáner de enlaces</h3>
                    <p>Analiza enlaces y detecta características sospechosas.</p>
                </a>

                <a href="index.php?seccion=alertas" class="tarjeta">
                    <div class="icono">🚨</div>
                    <h3>Alertas de seguridad</h3>
                    <p>Consulta avisos sobre amenazas digitales.</p>
                </a>

                <a href="index.php?seccion=reportes" class="tarjeta">
                    <div class="icono">📋</div>
                    <h3>Reportar incidentes</h3>
                    <p>Informa situaciones que pongan en riesgo tu seguridad.</p>
                </a>

                <a href="index.php?seccion=aprendizaje" class="tarjeta">
                    <div class="icono">📚</div>
                    <h3>Centro de aprendizaje</h3>
                    <p>Aprende buenas prácticas para proteger tus datos.</p>
                </a>

                <a href="index.php?seccion=evaluaciones" class="tarjeta">
                    <div class="icono">📝</div>
                    <h3>Evaluaciones</h3>
                    <p>Pon a prueba tus conocimientos de ciberseguridad.</p>
                </a>
                <?php if (($_SESSION["usuario_rol"] ?? "") === "admin"): ?>

<a href="index.php?seccion=resultados" class="tarjeta">
    <div class="icono">🏆</div>
    <h3>Resultados de alumnos</h3>
    <p>Consulta las calificaciones de los estudiantes.</p>
</a>

<?php endif; ?>

            </section>

            <section class="estado">

                <h3>🛡️ Tu seguridad importa</h3>

                <p>
                    <span>Consejo:</span>
                    Nunca compartas tus contraseñas ni abras enlaces
                    de remitentes desconocidos.
                </p>

            </section>

        <?php else: ?>

            <section class="panel-escaner">

                <h1>🚧 Apartado no encontrado</h1>

                <p>El apartado que buscas no existe.</p>

                <a class="volver" href="index.php">
                    Regresar al inicio
                </a>

            </section>

        <?php endif; ?>

        <footer>
            Campus Ciberseguro UMB © 2026
            <br>
            Plataforma universitaria de prevención digital
        </footer>

    </main>

</div>

<?php endif; ?>

</body>
</html>
