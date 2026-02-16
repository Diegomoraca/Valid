# Actualización de Configuración SFTP - Autenticación por Clave SSH

## 📋 Resumen de Cambios

Se han actualizado los archivos de configuración y el script Python para soportar **autenticación por clave privada SSH** en lugar de usar únicamente contraseña.

## 📁 Archivos Actualizados

### 1. **config.json**
**Cambios realizados:**
- Agregado el parámetro `auth_method` en la sección `connection`
- Valores posibles: `"key"` (clave privada) o `"password"` (contraseña)
- Actualmente configurado como: `"auth_method": "key"`

```json
"connection": {
  "host": "192.168.100.207",
  "port": 22,
  "mode": "transport",
  "known_hosts_path": "./my_known_hosts",
  "host_key_policy": "reject",
  "auth_method": "key"  ← NUEVO
}
```

### 2. **credenciales.json**
**Cambios realizados:**
- Agregado el parámetro `private_key_path` en la sección `sftp`
- Apunta al archivo de clave privada: `./sftpkey.priv`
- La contraseña se mantiene como respaldo

```json
"sftp": {
  "host": "192.168.100.207",
  "username": "proyectobi",
  "password": "913u4Isw9$ob",
  "port": 22,
  "private_key_path": "./sftpkey.priv"  ← NUEVO
}
```

### 3. **valid.py**
**Cambios realizados:**
- ✅ Soporte para autenticación por clave privada SSH
- ✅ Carga automática de claves RSA, Ed25519, ECDSA y DSS
- ✅ Funciona en modo `transport` y `sshclient`
- ✅ Validaciones mejoradas de credenciales según el método de autenticación
- ✅ Logs informativos sobre el método de autenticación utilizado
- ✅ Mantiene compatibilidad con autenticación por contraseña

**Nuevas variables de configuración:**
```python
AUTH_METHOD = CONFIG.get("connection", {}).get("auth_method", "password").lower()
SFTP_KEY_PATH = SECRETS.get("sftp", {}).get("private_key_path", "")
```

**Validaciones actualizadas:**
- Si `auth_method = "password"` → requiere contraseña
- Si `auth_method = "key"` → requiere `private_key_path`

### 4. **sftpkey.priv**
- Clave privada RSA sin passphrase
- Formato PEM estándar
- Lista para usar

## 🚀 Cómo Usar

### Opción A: Usar Autenticación por Clave SSH (Recomendado)

1. Asegúrate de que todos los archivos estén en el mismo directorio:
   - `config.json`
   - `credenciales.json`
   - `valid.py`
   - `sftpkey.priv`

2. Verifica los permisos del archivo de clave privada:
   ```bash
   chmod 600 sftpkey.priv
   ```

3. Ejecuta el script:
   ```bash
   python valid.py
   ```

4. El script usará automáticamente la clave privada para conectarse.

### Opción B: Volver a Usar Autenticación por Contraseña

Si prefieres usar contraseña en lugar de la clave:

1. Edita `config.json` y cambia:
   ```json
   "auth_method": "password"
   ```

2. La contraseña ya está configurada en `credenciales.json`, no necesitas cambiar nada más.

## 🔍 Logs y Verificación

Cuando ejecutes el script, verás logs como estos:

**Con autenticación por clave:**
```
INFO - Configuración de autenticación SFTP:
INFO -   - Método: key
INFO -   - Usuario: proyectobi
INFO -   - Clave privada: ./sftpkey.priv
INFO - Clave privada RSA cargada desde: ./sftpkey.priv
INFO - Autenticación por clave privada exitosa (transport)
INFO - Nueva conexión SFTP (transport)
```

**Con autenticación por contraseña:**
```
INFO - Configuración de autenticación SFTP:
INFO -   - Método: password
INFO -   - Usuario: proyectobi
INFO - Autenticación por contraseña exitosa (transport)
INFO - Nueva conexión SFTP (transport)
```

## ⚠️ Notas Importantes

1. **Seguridad de la clave privada:**
   - NUNCA compartas el archivo `sftpkey.priv`
   - Mantén permisos restrictivos (600 en Linux/Mac)
   - No lo subas a repositorios públicos

2. **Modo de conexión:**
   - Actualmente configurado en modo `transport`
   - También funciona con modo `sshclient`

3. **Compatibilidad:**
   - El código es retrocompatible
   - Puedes cambiar entre clave y contraseña sin modificar el script
   - Solo necesitas cambiar `auth_method` en `config.json`

4. **Host Key Policy:**
   - Actualmente: `"host_key_policy": "reject"` (más seguro)
   - Si tienes problemas con host keys, puedes cambiarlo temporalmente a `"auto"`

## 🐛 Solución de Problemas

### Error: "Archivo de clave privada no encontrado"
**Solución:** Verifica que `sftpkey.priv` esté en el mismo directorio que `valid.py`

### Error: "Permission denied (publickey)"
**Solución:** 
- Verifica que la clave pública correspondiente esté en el servidor
- Contacta al administrador del servidor SFTP

### Error: "Host key verification failed"
**Solución:** 
- Cambia `"host_key_policy"` a `"auto"` temporalmente
- O agrega el host key manualmente al archivo `my_known_hosts`

## 📞 Contacto y Soporte

Si encuentras algún problema:
1. Revisa los logs del script
2. Verifica la configuración en `config.json`
3. Confirma que las credenciales en `credenciales.json` sean correctas

## ✅ Checklist de Implementación

- [x] Archivo `config.json` actualizado con `auth_method`
- [x] Archivo `credenciales.json` actualizado con `private_key_path`
- [x] Script `valid.py` modificado con soporte para clave SSH
- [x] Archivo `sftpkey.priv` incluido
- [ ] Permisos de `sftpkey.priv` ajustados a 600
- [ ] Probar conexión SFTP con la nueva configuración
- [ ] Verificar que los archivos se descarguen correctamente

---

**Fecha de actualización:** 2026-02-03
**Versión:** 2.0 - Autenticación SSH habilitada
