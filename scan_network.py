import os
import sqlite3
import ipaddress
from scapy.all import ARP, Ether, srp

DB_NAME = "gestion_aulas.db"

# ==========================================
# 1. GESTIÓN DE BASE DE DATOS (Relacional)
# ==========================================
def inicializar_base_datos():
    """Crea las tablas relacionales si no existen."""
    conexion = sqlite3.connect(DB_NAME)
    cursor = conexion.cursor()
    
    # Habilitar soporte para llaves foráneas en SQLite
    cursor.execute("PRAGMA foreign_keys = ON;")
    
    # Tabla Aulas
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS aulas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL UNIQUE,
            ubicacion TEXT
        )
    """)
    
    # Tabla Dispositivos (Relacionada con Aulas)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS dispositivos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL UNIQUE,
            mac TEXT NOT NULL UNIQUE,
            tipo_recurso TEXT DEFAULT 'PC',
            aula_id INTEGER,
            FOREIGN KEY (aula_id) REFERENCES aulas(id) ON DELETE SET NULL
        )
    """)
    
    conexion.commit()
    conexion.close()

# ==========================================
# 2. MOTOR DE ESCANEO DE RED
# ==========================================
def escanear_red(rango_ip):
    """Realiza un barrido ARP en el rango especificado."""
    print(f"\n[+] Escaneando el rango: {rango_ip}...")
    try:
        paquete_arp = ARP(pdst=rango_ip)
        paquete_ethernet = Ether(dst="ff:ff:ff:ff:ff:ff")
        paquete_final = paquete_ethernet / paquete_arp
        
        respuestas, _ = srp(paquete_final, timeout=3, verbose=False)
        
        dispositivos = []
        for enviado, recibido in respuestas:
            dispositivos.append({
                'ip': recibido.psrc,
                'mac': recibido.hwsrc
            })
        return dispositivos
    except Exception as e:
        print(f"[-] Error en el escaneo: {e}")
        return []

# ==========================================
# 3. ACCIONES DEL MENÚ
# ==========================================
def accion_escanear_y_guardar():
    print("\n--- ESCANEAR RED Y REGISTRAR ---")
    rango = input("Introduce el rango de red (ej: 192.168.2.0/24): ").strip()
    
    try:
        ipaddress.ip_network(rango, strict=False)
    except ValueError:
        print("[-] Rango de red inválido.")
        return

    dispositivos = escanear_red(rango)
    
    if not dispositivos:
        print("[-] No se detectaron dispositivos o falta ejecutar como Administrador.")
        return
        
    print(f"[+] Se encontraron {len(dispositivos)} dispositivos.")
    
    # Mostrar aulas disponibles para asignar
    conexion = sqlite3.connect(DB_NAME)
    cursor = conexion.cursor()
    cursor.execute("SELECT id, nombre FROM aulas")
    aulas = cursor.fetchall()
    
    aula_id = None
    if aulas:
        print("\nAulas disponibles para asignar estos equipos:")
        for id_aula, nombre in aulas:
            print(f" [{id_aula}] {nombre}")
        print(" [0] No asignar a ningún aula por ahora")
        
        try:
            opcion_aula = int(input("Selecciona el ID del aula: "))
            if opcion_aula != 0:
                aula_id = opcion_aula
        except ValueError:
            print("[-] Selección inválida. Se guardarán sin aula asignada.")
    else:
        print("\n[*] Nota: No hay aulas creadas aún. Los equipos se guardarán sin aula.")

    # Insertar o actualizar en la BD (UPSERT)
    guardados = 0
    for d in dispositivos:
        try:
            cursor.execute("""
                INSERT INTO dispositivos (ip, mac, aula_id) 
                VALUES (?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, aula_id=coalesce(excluded.aula_id, dispositivos.aula_id)
            """, (d['ip'], d['mac'], aula_id))
            guardados += 1
        except sqlite3.Error as e:
            print(f"[-] Error al guardar dispositivo {d['ip']}: {e}")
            
    conexion.commit()
    conexion.close()
    print(f"[+] {guardados} dispositivos procesados/actualizados en la Base de Datos.")

def accion_crear_aula():
    print("\n--- CREAR NUEVA AULA ---")
    nombre = input("Nombre del Aula (ej: Laboratorio A, Aula 102): ").strip()
    ubicacion = input("Ubicación/Piso (ej: Planta Alta): ").strip()
    
    if not nombre:
        print("[-] El nombre no puede estar vacío.")
        return
        
    conexion = sqlite3.connect(DB_NAME)
    cursor = conexion.cursor()
    try:
        cursor.execute("INSERT INTO aulas (nombre, ubicacion) VALUES (?, ?)", (nombre, ubicacion))
        conexion.commit()
        print(f"[+] Aula '{nombre}' creada exitosamente.")
    except sqlite3.IntegrityError:
        print("[-] Error: Ya existe un aula con ese nombre.")
    finally:
        conexion.close()

def accion_reporte_inventario():
    print("\n--- INVENTARIO POR AULA Y RECURSOS ---")
    conexion = sqlite3.connect(DB_NAME)
    cursor = conexion.cursor()
    
    # Consulta SQL Relacional con LEFT JOIN
    cursor.execute("""
        SELECT d.ip, d.mac, d.tipo_recurso, IFNULL(a.nombre, 'Sin Aula Asignada') 
        FROM dispositivos d
        LEFT JOIN aulas a ON d.aula_id = a.id
        ORDER BY a.nombre ASC
    """)
    filas = cursor.fetchall()
    conexion.close()
    
    if not filas:
        print("[-] La base de datos está vacía.")
        return
        
    print(f"\n{'AULA':<25}{'TIPO':<10}{'DIRECCIÓN IP':<18}{'DIRECCIÓN MAC':<20}")
    print("=" * 73)
    for ip, mac, tipo, aula in filas:
        print(f"{aula:<25}{tipo:<10}{ip:<18}{mac:<20}")
    print("=" * 73 + "\n")

# ==========================================
# 4. MENÚ INTERACTIVO (CLI)
# ==========================================
def menu_principal():
    inicializar_base_datos()
    
    while True:
        print("=" * 45)
        print("  SISTEMA DE GESTIÓN DE RED Y RECURSOS  ")
        print("=" * 45)
        print("1. Crear/Registrar un Aula nueva")
        print("2. Escanear red local y asignar a un Aula")
        print("3. Ver reporte global de recursos por Aula")
        print("4. Salir")
        print("-" * 45)
        
        opcion = input("Selecciona una opción (1-4): ").strip()
        
        if opcion == "1":
            accion_crear_aula()
        elif opcion == "2":
            accion_escanear_y_guardar()
        elif opcion == "3":
            accion_reporte_inventario()
        elif opcion == "4":
            print("\n[+] Saliendo del sistema. ¡Hasta luego, Corazón de Roble!")
            break
        else:
            print("[-] Opción incorrecta. Intenta de nuevo.")
        
        input("\nPresiona Enter para continuar...")
        # Limpia la pantalla según el sistema operativo para mantener la terminal limpia
        os.system('cls' if os.name == 'nt' else 'clear')

if __name__ == "__main__":
    menu_principal()