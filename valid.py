import pandas as pd
import paramiko
import queue
from pathlib import Path
import logging
import json
from contextlib import contextmanager
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import smtplib
import threading
import atexit
from typing import Dict, List, Tuple, Optional
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import tempfile
import os

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
LOG_FMT = "%(asctime)s - %(threadName)s - %(levelname)s - %(message)s"
logging.basicConfig(level=logging.INFO, format=LOG_FMT)
logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------------
# Configuración
# -----------------------------------------------------------------------------
CFG_PATH = Path("config.json")
SEC_PATH = Path("credenciales.json")

def load_json(path: Path) -> dict:
    """Carga un archivo JSON de forma segura."""
    if not path.exists():
        raise FileNotFoundError(f"Archivo no encontrado: {path}")
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)

# Cargar configuraciones
RAW_CFG = load_json(CFG_PATH)
SECRETS = load_json(SEC_PATH)

# Validar estructura de configuración
if "sftp" not in RAW_CFG or not RAW_CFG["sftp"]:
    raise KeyError("El archivo config.json debe contener la clave 'sftp' con al menos un objeto de configuración")

CONFIG = RAW_CFG["sftp"][0]
MAX_THREADS = CONFIG.get("etl", {}).get("max_threads", 5)

# Pools de conexiones
sftp_pool = queue.Queue(maxsize=MAX_THREADS)
hana_connection_pool = queue.Queue(maxsize=CONFIG.get("hana_pool_size", 3))
sftp_lock = threading.Lock()

# Configuración SFTP
SFTP_MODE = CONFIG.get("connection", {}).get("mode", "transport").lower()
KNOWN_HOSTS_PATH = CONFIG.get("connection", {}).get("known_hosts_path")
HOST_KEY_POLICY = CONFIG.get("connection", {}).get("host_key_policy", "reject").lower()
AUTH_METHOD = CONFIG.get("connection", {}).get("auth_method", "password").lower()
FTP_HOST = CONFIG.get("connection", {}).get("host", "")
FTP_PORT = CONFIG.get("connection", {}).get("port", 22)

# Configuración de descifrado AES
ENCRYPTION_CFG = CONFIG.get("encryption", {})
ENCRYPTION_ENABLED = ENCRYPTION_CFG.get("enabled", True)  # Por defecto habilitado
ENCRYPTION_MODE = ENCRYPTION_CFG.get("mode", "GCM")  # GCM o CBC
ENCRYPTION_KEY = SECRETS.get("encryption", {}).get("key", "")
IS_HEX_FORMAT = ENCRYPTION_CFG.get("is_hex", False)

# Log de configuración de encriptación
logger.info(f"Configuración de descifrado:")
logger.info(f"  - Habilitado: {ENCRYPTION_ENABLED}")
logger.info(f"  - Modo: {ENCRYPTION_MODE}")
logger.info(f"  - Formato Hex: {IS_HEX_FORMAT}")
logger.info(f"  - Clave configurada: {'Sí' if ENCRYPTION_KEY else 'No'}")

# Configuración Email
EMAIL_CFG = CONFIG.get("email", {})
EMAIL_SEC = SECRETS.get("email", {})

# Credenciales
SFTP_USER = SECRETS.get("sftp", {}).get("username", "")
SFTP_PASS = SECRETS.get("sftp", {}).get("password", "")
SFTP_KEY_PATH = SECRETS.get("sftp", {}).get("private_key_path", "")
HANA_USER = SECRETS.get("database2", {}).get("usuario", "")
HANA_PASS = SECRETS.get("database2", {}).get("pass", "")

FILES = CONFIG.get("paths", {}).get("sftp_in", "")
LOCAL_TEMP_DIR = Path(CONFIG.get("paths", {}).get("local_temp", "./temp_sftp"))

# Log de configuración de autenticación
logger.info(f"Configuración de autenticación SFTP:")
logger.info(f"  - Método: {AUTH_METHOD}")
logger.info(f"  - Usuario: {SFTP_USER}")
if AUTH_METHOD == "key":
    logger.info(f"  - Clave privada: {SFTP_KEY_PATH}")

# Validaciones críticas
if not all([FTP_HOST, SFTP_USER]):
    raise ValueError("Faltan credenciales SFTP críticas en la configuración")

if AUTH_METHOD == "password" and not SFTP_PASS:
    raise ValueError("Método de autenticación 'password' requiere contraseña")

if AUTH_METHOD == "key" and not SFTP_KEY_PATH:
    raise ValueError("Método de autenticación 'key' requiere la ruta de la clave privada")

if ENCRYPTION_ENABLED and not ENCRYPTION_KEY:
    raise ValueError("Descifrado habilitado pero no se proporcionó la clave de descifrado")

# Crear directorio temporal si no existe
LOCAL_TEMP_DIR.mkdir(parents=True, exist_ok=True)

# -----------------------------------------------------------------------------
# Clase de Descifrado AES
# -----------------------------------------------------------------------------

class AESDecryptor:
    """Clase para manejar el descifrado de archivos usando AES."""
    
    def __init__(self, key: str, mode: str = "GCM"):
        self.mode = mode.upper()
        self.key = self._prepare_key(key)
        
        if self.mode not in ["GCM", "CBC"]:
            raise ValueError(f"Modo no soportado: {mode}")
        
        logger.info(f"AESDecryptor inicializado con modo {self.mode}")
    
    def _prepare_key(self, key: str) -> bytes:
        """Prepara la clave ajustándola a 16, 24 o 32 bytes."""
        key_bytes = key.encode('utf-8')
        key_len = len(key_bytes)
        
        if key_len <= 16:
            target_len = 16
        elif key_len <= 24:
            target_len = 24
        else:
            target_len = 32
        
        if key_len < target_len:
            key_bytes = key_bytes.ljust(target_len, b'\x00')
        elif key_len > target_len:
            key_bytes = key_bytes[:target_len]
        
        return key_bytes
    
    def decrypt_bytes(self, encrypted_data: bytes) -> bytes:
        """Descifra datos en bytes."""
        if self.mode == "GCM":
            return self._decrypt_gcm(encrypted_data)
        else:
            return self._decrypt_cbc(encrypted_data)
    
    def _decrypt_gcm(self, encrypted_data: bytes) -> bytes:
        """Descifra usando AES-GCM."""
        try:
            iv = encrypted_data[:16]
            ciphertext_and_tag = encrypted_data[16:]
            
            cipher = AES.new(self.key, AES.MODE_GCM, nonce=iv)
            decrypted = cipher.decrypt_and_verify(
                ciphertext_and_tag[:-16],
                ciphertext_and_tag[-16:]
            )
            
            return decrypted
            
        except ValueError as e:
            logger.error(f"Error de autenticación GCM: {e}")
            raise ValueError("Descifrado GCM fallido")
        except Exception as e:
            logger.error(f"Error en descifrado GCM: {e}")
            raise
    
    def _decrypt_cbc(self, encrypted_data: bytes) -> bytes:
        """Descifra usando AES-CBC."""
        try:
            iv = encrypted_data[:16]
            ciphertext = encrypted_data[16:]
            
            cipher = AES.new(self.key, AES.MODE_CBC, iv)
            decrypted = cipher.decrypt(ciphertext)
            decrypted = unpad(decrypted, AES.block_size)
            
            return decrypted
            
        except ValueError as e:
            logger.error(f"Error en padding CBC: {e}")
            raise ValueError("Descifrado CBC fallido")
        except Exception as e:
            logger.error(f"Error en descifrado CBC: {e}")
            raise
    
    def decrypt_file(self, input_path: Path, output_path: Path, is_hex: bool = False) -> bool:
        """Descifra un archivo completo."""
        try:
            logger.info(f"🔓 Descifrando: {input_path.name}")
            logger.info(f"   Modo: {self.mode}, Formato Hex: {is_hex}")
            
            # Leer archivo
            with open(input_path, 'rb') as f:
                encrypted_data = f.read()
            
            logger.info(f"   Tamaño archivo cifrado: {len(encrypted_data)} bytes")
            
            # Convertir de hex si es necesario
            if is_hex:
                try:
                    encrypted_data = bytes.fromhex(encrypted_data.decode('utf-8').strip())
                    logger.info(f"   Convertido de hex: {len(encrypted_data)} bytes")
                except Exception as e:
                    logger.error(f"   Error convirtiendo de hex: {e}")
                    raise
            
            # Descifrar
            try:
                decrypted = self.decrypt_bytes(encrypted_data)
                logger.info(f"   Tamaño descifrado: {len(decrypted)} bytes")
            except Exception as e:
                logger.error(f"   Error en descifrado: {e}")
                raise
            
            # Guardar
            with open(output_path, 'wb') as f:
                f.write(decrypted)
            
            logger.info(f"✅ Descifrado exitoso: {output_path.name}")
            return True
            
        except Exception as e:
            logger.error(f"❌ Error al descifrar archivo {input_path.name}: {e}")
            return False


# -----------------------------------------------------------------------------
# Gestión de conexiones SFTP
# -----------------------------------------------------------------------------

def cleanup_connection_pools():
    """Limpia todos los pools de conexiones."""
    logger.info("Limpiando pools de conexiones...")
    
    closed_sftp = 0
    while not sftp_pool.empty():
        try:
            sftp_conn, backend = sftp_pool.get_nowait()
            _close_sftp_safely(sftp_conn, backend)
            closed_sftp += 1
        except queue.Empty:
            break
        except Exception as e:
            logger.error(f"Error cerrando conexión SFTP: {e}")
    
    closed_hana = 0
    while not hana_connection_pool.empty():
        try:
            conn = hana_connection_pool.get_nowait()
            conn.close()
            closed_hana += 1
        except queue.Empty:
            break
        except Exception as e:
            logger.error(f"Error cerrando conexión HANA: {e}")
    
    logger.info(f"Pools limpiados: {closed_sftp} SFTP, {closed_hana} HANA")

def _close_sftp_safely(sftp_conn, backend):
    """Cierra una conexión SFTP de forma segura."""
    try:
        if sftp_conn:
            sftp_conn.close()
    except Exception:
        pass
    
    try:
        if backend:
            backend.close()
    except Exception:
        pass

def _is_connection_alive(backend) -> bool:
    """Verifica si una conexión SFTP sigue activa."""
    try:
        if isinstance(backend, paramiko.Transport):
            return backend.is_active()
        else:
            transport = backend.get_transport()
            return transport is not None and transport.is_active()
    except Exception:
        return False

def _create_sftp_connection() -> Tuple[paramiko.SFTPClient, object]:
    """Crea una nueva conexión SFTP."""
    if SFTP_MODE == "transport":
        return _create_transport_connection()
    else:
        return _create_sshclient_connection()

def _create_transport_connection() -> Tuple[paramiko.SFTPClient, paramiko.Transport]:
    """Crea conexión SFTP usando Transport."""
    transport = paramiko.Transport((FTP_HOST, FTP_PORT))
    
    if AUTH_METHOD == "key":
        # Autenticación por clave privada
        key_path = Path(SFTP_KEY_PATH)
        if not key_path.exists():
            raise FileNotFoundError(f"Archivo de clave privada no encontrado: {SFTP_KEY_PATH}")
        
        # Intentar cargar la clave privada (sin passphrase)
        try:
            private_key = paramiko.RSAKey.from_private_key_file(str(key_path))
            logger.info(f"Clave privada RSA cargada desde: {SFTP_KEY_PATH}")
        except paramiko.ssh_exception.PasswordRequiredException:
            # Si la clave requiere passphrase (no debería ser el caso según el archivo)
            raise ValueError("La clave privada requiere una passphrase. Configure la passphrase en credenciales.json")
        except Exception as e:
            # Intentar con otros tipos de clave
            try:
                private_key = paramiko.Ed25519Key.from_private_key_file(str(key_path))
                logger.info(f"Clave privada Ed25519 cargada desde: {SFTP_KEY_PATH}")
            except:
                try:
                    private_key = paramiko.ECDSAKey.from_private_key_file(str(key_path))
                    logger.info(f"Clave privada ECDSA cargada desde: {SFTP_KEY_PATH}")
                except:
                    private_key = paramiko.DSSKey.from_private_key_file(str(key_path))
                    logger.info(f"Clave privada DSS cargada desde: {SFTP_KEY_PATH}")
        
        transport.connect(username=SFTP_USER, pkey=private_key)
        logger.info("Autenticación por clave privada exitosa (transport)")
    else:
        # Autenticación por contraseña
        transport.connect(username=SFTP_USER, password=SFTP_PASS)
        logger.info("Autenticación por contraseña exitosa (transport)")
    
    sftp_conn = paramiko.SFTPClient.from_transport(transport)
    logger.info("Nueva conexión SFTP (transport)")
    return sftp_conn, transport

def _create_sshclient_connection() -> Tuple[paramiko.SFTPClient, paramiko.SSHClient]:
    """Crea conexión SFTP usando SSHClient."""
    client = paramiko.SSHClient()
    
    if HOST_KEY_POLICY == "auto":
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    elif HOST_KEY_POLICY == "reject":
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        client.set_missing_host_key_policy(paramiko.WarningPolicy())
    
    if KNOWN_HOSTS_PATH:
        kh = Path(KNOWN_HOSTS_PATH)
        if not kh.exists():
            kh.parent.mkdir(parents=True, exist_ok=True)
            kh.touch()
            logger.info(f"Archivo de known_hosts creado: {KNOWN_HOSTS_PATH}")
        client.load_host_keys(str(kh))
    
    if AUTH_METHOD == "key":
        # Autenticación por clave privada
        key_path = Path(SFTP_KEY_PATH)
        if not key_path.exists():
            raise FileNotFoundError(f"Archivo de clave privada no encontrado: {SFTP_KEY_PATH}")
        
        client.connect(
            hostname=FTP_HOST,
            port=FTP_PORT,
            username=SFTP_USER,
            key_filename=str(key_path),
            timeout=30,
            allow_agent=False,
            look_for_keys=False
        )
        logger.info(f"Autenticación por clave privada exitosa (sshclient) con {FTP_HOST}")
    else:
        # Autenticación por contraseña
        client.connect(
            hostname=FTP_HOST,
            port=FTP_PORT,
            username=SFTP_USER,
            password=SFTP_PASS,
            timeout=30,
            allow_agent=False,
            look_for_keys=False
        )
        logger.info(f"Autenticación por contraseña exitosa (sshclient) con {FTP_HOST}")
    
    sftp_conn = client.open_sftp()
    logger.info(f"Nueva conexión SFTP (sshclient) con {FTP_HOST}")
    return sftp_conn, client

@contextmanager
def get_sftp_connection():
    """Context manager para conexiones SFTP."""
    sftp_conn = None
    backend = None
    from_pool = False
    
    try:
        try:
            sftp_conn, backend = sftp_pool.get_nowait()
            
            if _is_connection_alive(backend):
                logger.info("Conexión SFTP obtenida del pool")
                from_pool = True
            else:
                logger.warning("Conexión del pool inactiva, creando nueva...")
                _close_sftp_safely(sftp_conn, backend)
                sftp_conn, backend = None, None
                raise queue.Empty
                
        except queue.Empty:
            with sftp_lock:
                sftp_conn, backend = _create_sftp_connection()
        
        yield sftp_conn
        
    except Exception as e:
        logger.error(f"Error en conexión SFTP: {e}")
        if sftp_conn and backend and not from_pool:
            _close_sftp_safely(sftp_conn, backend)
        raise
        
    finally:
        if sftp_conn and backend:
            try:
                if from_pool or not sftp_pool.full():
                    sftp_pool.put((sftp_conn, backend))
                else:
                    _close_sftp_safely(sftp_conn, backend)
            except Exception as e:
                logger.error(f"Error devolviendo conexión al pool: {e}")
                _close_sftp_safely(sftp_conn, backend)


def enviar_correo_con_df(df: pd.DataFrame, motivo: str = "Carga valid Hana") -> bool:
    """Envía un correo con el contenido de un DataFrame."""
    try:
        remitente = EMAIL_SEC.get("sender", "cgsusaab@colsubsidio.com")
        password = EMAIL_SEC.get("password")
        
        if not remitente or not password:
            logger.warning("No hay remitente/contraseña configurados.")
            return False
        
        destinatarios = EMAIL_CFG.get("to", ["angecanbal@colsubsidio.com"])
        cc = EMAIL_CFG.get("cc", ["ArquitectosDaia@colsubsidio.com"])
        asunto = EMAIL_CFG.get("subject", motivo)
        smtp_host = EMAIL_CFG.get("smtp_host", "smtp-mail.outlook.com")
        smtp_port = EMAIL_CFG.get("smtp_port", 587)
        
        mensaje = MIMEMultipart("alternative")
        mensaje["Subject"] = asunto
        mensaje["From"] = remitente
        mensaje["To"] = ", ".join(destinatarios)
        mensaje["Cc"] = ", ".join(cc)
        
        tabla_html = df.to_html(index=False, border=1, classes="tabla-datos")
        html = f"""
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; }}
                .tabla-datos {{ border-collapse: collapse; width: 100%; }}
                .tabla-datos th, .tabla-datos td {{ 
                    border: 1px solid #ddd; 
                    padding: 8px; 
                    text-align: left; 
                }}
                .tabla-datos th {{ background-color: #4CAF50; color: white; }}
            </style>
        </head>
        <body>
            <b>Cordial Saludo:</b><br><br>
            Se realizó la ejecución del proceso de carga del archivo valid a hana.<br><br>
            <b>Contenido:</b><br><br>
            {tabla_html}<br><br>
            <b>Cordialmente,</b><br>
            DAIA
        </body>
        </html>
        """
        
        mensaje.attach(MIMEText(html, "html"))
        
        with smtplib.SMTP(host=smtp_host, port=smtp_port, timeout=30) as conexion:
            conexion.ehlo()
            conexion.starttls()
            conexion.login(user=remitente, password=password)
            conexion.sendmail(
                from_addr=remitente,
                to_addrs=destinatarios + cc,
                msg=mensaje.as_string()
            )
        
        logger.info("Correo enviado exitosamente.")
        return True
        
    except Exception as e:
        logger.error(f"Error al enviar el correo: {e}")
        return False

# -----------------------------------------------------------------------------
# Procesamiento de archivos
# -----------------------------------------------------------------------------

def leer_archivo_como_df(archivo_path: Path) -> Optional[pd.DataFrame]:
    """
    Lee un archivo y lo convierte en DataFrame.
    Detecta automáticamente el formato (CSV, TXT, Excel, etc.)
    
    Args:
        archivo_path: Ruta al archivo
        
    Returns:
        DataFrame o None si falla
    """
    try:
        extension = archivo_path.suffix.lower()
        
        # CSV
        if extension in ['.csv', '.txt']:
            # Intentar detectar el delimitador
            with open(archivo_path, 'r', encoding='utf-8', errors='ignore') as f:
                primera_linea = f.readline()
                
            # Detectar delimitador más común
            delimitadores = [',', ';', '|', '\t']
            delimiter = max(delimitadores, key=lambda d: primera_linea.count(d))
            
            logger.info(f"Leyendo {archivo_path.name} con delimitador '{delimiter}'")
            df = pd.read_csv(
                archivo_path,
                delimiter=delimiter,
                encoding='utf-8',
                low_memory=False,
                skipinitialspace=True
            )
            
        # Excel
        elif extension in ['.xlsx', '.xls']:
            logger.info(f"Leyendo archivo Excel: {archivo_path.name}")
            df = pd.read_excel(archivo_path)
            
        # JSON
        elif extension == '.json':
            logger.info(f"Leyendo archivo JSON: {archivo_path.name}")
            df = pd.read_json(archivo_path)
            
        else:
            logger.warning(f"Formato no reconocido: {extension}, intentando como CSV")
            df = pd.read_csv(archivo_path, encoding='utf-8', low_memory=False)
        
        # Limpiar nombres de columnas (eliminar espacios)
        df.columns = df.columns.str.strip()
        
        # Agregar columna con el nombre del archivo origen
        df['archivo_origen'] = archivo_path.name
        
        logger.info(f"✓ Archivo leído: {archivo_path.name} ({len(df)} filas, {len(df.columns)-1} columnas)")
        return df
        
    except Exception as e:
        logger.error(f"Error leyendo archivo {archivo_path.name}: {e}")
        return None

def consolidar_dataframes(dfs: List[pd.DataFrame]) -> pd.DataFrame:
    """
    Consolida múltiples DataFrames en uno solo.
    
    Args:
        dfs: Lista de DataFrames
        
    Returns:
        DataFrame consolidado
    """
    if not dfs:
        logger.warning("No hay DataFrames para consolidar")
        return pd.DataFrame()
    
    try:
        # Concatenar todos los DataFrames
        df_consolidado = pd.concat(dfs, ignore_index=True, sort=False)
        
        logger.info(f"✓ Consolidación exitosa: {len(df_consolidado)} filas totales")
        logger.info(f"  - Archivos procesados: {df_consolidado['archivo_origen'].nunique()}")
        logger.info(f"  - Columnas: {list(df_consolidado.columns)}")
        
        return df_consolidado
        
    except Exception as e:
        logger.error(f"Error consolidando DataFrames: {e}")
        return pd.DataFrame()

def guardar_dataframe_consolidado(df: pd.DataFrame, nombre_salida: str = "consolidado.csv") -> bool:
    """
    Guarda el DataFrame consolidado en un archivo.
    
    Args:
        df: DataFrame a guardar
        nombre_salida: Nombre del archivo de salida
        
    Returns:
        True si se guardó exitosamente
    """
    try:
        output_path = LOCAL_TEMP_DIR / nombre_salida
        
        if nombre_salida.endswith('.csv'):
            df.to_csv(output_path, index=False, encoding='utf-8')
        elif nombre_salida.endswith('.xlsx'):
            df.to_excel(output_path, index=False, engine='openpyxl')
        else:
            df.to_csv(output_path, index=False, encoding='utf-8')
        
        logger.info(f"✓ DataFrame consolidado guardado en: {output_path}")
        return True
        
    except Exception as e:
        logger.error(f"Error guardando DataFrame consolidado: {e}")
        return False

def descargar_y_descifrar_archivo(sftp, archivo: str, remote_path: str) -> Optional[Path]:
    """
    Descarga un archivo del SFTP y lo descifra si está habilitado.
    
    Args:
        sftp: Conexión SFTP activa
        archivo: Nombre del archivo
        remote_path: Ruta remota del directorio
        
    Returns:
        Path al archivo descifrado o None si falla
    """
    try:
        # Ruta remota completa
        remote_file = f"{remote_path}/{archivo}"
        
        # Descargar archivo cifrado
        local_encrypted = LOCAL_TEMP_DIR / f"enc_{archivo}"
        logger.info(f"Descargando: {archivo}")
        sftp.get(remote_file, str(local_encrypted))
        logger.info(f"✓ Archivo descargado: {archivo} ({local_encrypted.stat().st_size} bytes)")
        
        # Verificar si el descifrado está habilitado
        if not ENCRYPTION_ENABLED:
            logger.warning(f"⚠️ Descifrado DESHABILITADO en configuración, usando archivo original")
            # Renombrar para mantener consistencia
            local_final = LOCAL_TEMP_DIR / f"dec_{archivo}"
            local_encrypted.rename(local_final)
            return local_final
        
        # Verificar que existe la clave
        if not ENCRYPTION_KEY:
            logger.error(f"❌ No se proporcionó clave de descifrado. Revisa credenciales.json")
            return None
        
        # Descifrar archivo
        local_decrypted = LOCAL_TEMP_DIR / f"dec_{archivo}"
        logger.info(f"🔓 Iniciando descifrado con modo {ENCRYPTION_MODE}...")
        
        decryptor = AESDecryptor(ENCRYPTION_KEY, ENCRYPTION_MODE)
        
        if decryptor.decrypt_file(local_encrypted, local_decrypted, IS_HEX_FORMAT):
            logger.info(f"✓ Archivo descifrado exitosamente: {archivo}")
            # Eliminar archivo cifrado
            try:
                local_encrypted.unlink()
                logger.debug(f"Archivo cifrado eliminado: {local_encrypted.name}")
            except Exception as e:
                logger.warning(f"No se pudo eliminar archivo cifrado: {e}")
            
            return local_decrypted
        else:
            logger.error(f"❌ Fallo al descifrar: {archivo}")
            return None
            
    except Exception as e:
        logger.error(f"❌ Error procesando archivo {archivo}: {e}", exc_info=True)
        return None

def leer_archivo_como_df(archivo_path: Path) -> Optional[pd.DataFrame]:
    """
    Lee un archivo y lo convierte en DataFrame.
    Detecta automáticamente el formato (CSV, TXT, Excel, etc.)
    
    Args:
        archivo_path: Ruta al archivo
        
    Returns:
        DataFrame o None si falla
    """
    try:
        extension = archivo_path.suffix.lower()
        
        # CSV
        if extension in ['.csv', '.txt']:
            # Intentar detectar el delimitador
            with open(archivo_path, 'r', encoding='utf-8', errors='ignore') as f:
                primera_linea = f.readline()
                
            # Detectar delimitador más común
            delimitadores = [',', ';', '|', '\t']
            delimiter = max(delimitadores, key=lambda d: primera_linea.count(d))
            
            logger.info(f"Leyendo {archivo_path.name} con delimitador '{delimiter}'")
            df = pd.read_csv(
                archivo_path,
                delimiter=delimiter,
                encoding='utf-8',
                low_memory=False,
                skipinitialspace=True
            )
            
        # Excel
        elif extension in ['.xlsx', '.xls']:
            logger.info(f"Leyendo archivo Excel: {archivo_path.name}")
            df = pd.read_excel(archivo_path)
            
        # JSON
        elif extension == '.json':
            logger.info(f"Leyendo archivo JSON: {archivo_path.name}")
            df = pd.read_json(archivo_path)
            
        else:
            logger.warning(f"Formato no reconocido: {extension}, intentando como CSV")
            df = pd.read_csv(archivo_path, encoding='utf-8', low_memory=False)
        
        # Limpiar nombres de columnas (eliminar espacios)
        df.columns = df.columns.str.strip()
        
        # Agregar columna con el nombre del archivo origen
        df['archivo_origen'] = archivo_path.name
        
        logger.info(f"✓ Archivo leído: {archivo_path.name} ({len(df)} filas, {len(df.columns)-1} columnas)")
        return df
        
    except Exception as e:
        logger.error(f"Error leyendo archivo {archivo_path.name}: {e}")
        return None

def consolidar_dataframes(dfs: List[pd.DataFrame]) -> pd.DataFrame:
    """
    Consolida múltiples DataFrames en uno solo.
    
    Args:
        dfs: Lista de DataFrames
        
    Returns:
        DataFrame consolidado
    """
    if not dfs:
        logger.warning("No hay DataFrames para consolidar")
        return pd.DataFrame()
    
    try:
        # Concatenar todos los DataFrames
        df_consolidado = pd.concat(dfs, ignore_index=True, sort=False)
        
        logger.info(f"✓ Consolidación exitosa: {len(df_consolidado)} filas totales")
        logger.info(f"  - Archivos procesados: {df_consolidado['archivo_origen'].nunique()}")
        logger.info(f"  - Columnas: {list(df_consolidado.columns)}")
        
        return df_consolidado
        
    except Exception as e:
        logger.error(f"Error consolidando DataFrames: {e}")
        return pd.DataFrame()

def guardar_dataframe_consolidado(df: pd.DataFrame, nombre_salida: str = "consolidado.csv") -> bool:
    """
    Guarda el DataFrame consolidado en un archivo.
    
    Args:
        df: DataFrame a guardar
        nombre_salida: Nombre del archivo de salida
        
    Returns:
        True si se guardó exitosamente
    """
    try:
        output_path = LOCAL_TEMP_DIR / nombre_salida
        
        if nombre_salida.endswith('.csv'):
            df.to_csv(output_path, index=False, encoding='utf-8')
        elif nombre_salida.endswith('.xlsx'):
            df.to_excel(output_path, index=False, engine='openpyxl')
        else:
            df.to_csv(output_path, index=False, encoding='utf-8')
        
        logger.info(f"✓ DataFrame consolidado guardado en: {output_path}")
        return True
        
    except Exception as e:
        logger.error(f"Error guardando DataFrame consolidado: {e}")
        return False

def procesar_archivos_paralelo():
    """Procesa archivos desde el servidor SFTP y los consolida en un DataFrame."""
    logger.info("=== INICIANDO PROCESAMIENTO Y CONSOLIDACIÓN ===")
    archivos_procesados = []
    archivos_fallidos = []
    dataframes = []
    
    try:
        with get_sftp_connection() as sftp:
            logger.info(f"Listando archivos en: {FILES}")
            
            if not FILES:
                logger.error("Ruta de archivos SFTP no configurada")
                return None
            
            archivos_remotos = sftp.listdir(FILES)
            logger.info(f"Encontrados {len(archivos_remotos)} archivos")
            
            for archivo in archivos_remotos:
                # Saltar directorios y archivos ocultos
                if archivo.startswith('.'):
                    continue
                    
                logger.info(f"Procesando: {archivo}")
                
                # Descargar y descifrar (si está habilitado)
                archivo_local = descargar_y_descifrar_archivo(sftp, archivo, FILES)
                
                if archivo_local:
                    # Leer archivo como DataFrame
                    df = leer_archivo_como_df(archivo_local)
                    
                    if df is not None and not df.empty:
                        dataframes.append(df)
                        archivos_procesados.append(archivo)
                        logger.info(f"✓ Procesado exitosamente: {archivo}")
                    else:
                        archivos_fallidos.append(archivo)
                        logger.warning(f"✗ Archivo vacío o no se pudo leer: {archivo}")
                    
                    # Limpiar archivo temporal
                    try:
                        archivo_local.unlink()
                    except Exception:
                        pass
                else:
                    archivos_fallidos.append(archivo)
            
            # Consolidar DataFrames
            logger.info(f"\n{'='*60}")
            logger.info("CONSOLIDANDO DATAFRAMES...")
            df_consolidado = consolidar_dataframes(dataframes)
            
            # Resumen
            logger.info(f"\n{'='*60}")
            logger.info(f"RESUMEN DE PROCESAMIENTO:")
            logger.info(f"Archivos procesados: {len(archivos_procesados)}")
            logger.info(f"Archivos fallidos: {len(archivos_fallidos)}")
            logger.info(f"Total de registros: {len(df_consolidado)}")
            logger.info(f"{'='*60}\n")
            
            # Guardar DataFrame consolidado
            if not df_consolidado.empty:
                guardar_dataframe_consolidado(df_consolidado, "consolidado.csv")
                
                # Crear resumen para email
                resumen_data = {
                    'Archivo': archivos_procesados + archivos_fallidos,
                    'Estado': ['Exitoso'] * len(archivos_procesados) + ['Fallido'] * len(archivos_fallidos),
                    'Registros': [
                        len(df_consolidado[df_consolidado['archivo_origen'] == arch]) 
                        if arch in archivos_procesados else 0 
                        for arch in (archivos_procesados + archivos_fallidos)
                    ]
                }
                df_resumen = pd.DataFrame(resumen_data)
                
                # Agregar fila de totales
                df_total = pd.DataFrame({
                    'Archivo': ['TOTAL'],
                    'Estado': [f"{len(archivos_procesados)} exitosos"],
                    'Registros': [len(df_consolidado)]
                })
                df_resumen = pd.concat([df_resumen, df_total], ignore_index=True)
                
                # Enviar correo con resumen
                enviar_correo_con_df(df_resumen, "Resumen de consolidación SFTP")
                
                return df_consolidado
            else:
                logger.warning("No se generó DataFrame consolidado (todos los archivos fallaron)")
                return None
                
    except FileNotFoundError as e:
        logger.error(f"Directorio no encontrado: {e}")
        return None
    except Exception as e:
        logger.error(f"Error en procesamiento principal: {e}", exc_info=True)
        return None
    finally:
        cleanup_connection_pools()
        
        # Limpiar archivos temporales restantes (excepto el consolidado)
        try:
            for temp_file in LOCAL_TEMP_DIR.glob("*"):
                if not temp_file.name.startswith("consolidado"):
                    temp_file.unlink()
            logger.info("Archivos temporales limpiados")
        except Exception as e:
            logger.error(f"Error limpiando temporales: {e}")

# -----------------------------------------------------------------------------
# Limpieza automática
# -----------------------------------------------------------------------------
atexit.register(cleanup_connection_pools)

# -----------------------------------------------------------------------------
# Ejecución
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    # Ejecutar procesamiento y obtener DataFrame consolidado
    df_final = procesar_archivos_paralelo()
    
    if df_final is not None and not df_final.empty:
        logger.info(f"\n{'='*60}")
        logger.info("DATAFRAME CONSOLIDADO GENERADO EXITOSAMENTE")
        logger.info(f"Total de registros: {len(df_final)}")
        logger.info(f"Columnas: {list(df_final.columns)}")
        logger.info(f"{'='*60}\n")
        
        # Aquí puedes hacer lo que necesites con el DataFrame consolidado
        # Por ejemplo: cargar a HANA, realizar análisis, etc.
        
        # Ejemplo: Mostrar primeras filas
        print("\nPrimeras 5 filas del DataFrame consolidado:")
        print(df_final.head())
        
        # Ejemplo: Estadísticas básicas
        print("\nEstadísticas por archivo origen:")
        print(df_final.groupby('archivo_origen').size())
    else:
        logger.error("No se pudo generar el DataFrame consolidado")