# Arquitectura de ARCANA

## 1. Alcance

Aplicación de escritorio punto a punto, sin servidor central ni base de datos. Una misma aplicación puede actuar como emisor o receptor. El receptor escucha por TCP; la interfaz inicia el servidor en 0.0.0.0, por lo que el acceso debe limitarse mediante el firewall a una LAN confiable.

## 2. Componentes

| Capa | Responsabilidad | Archivos principales |
|---|---|---|
| UI | Conexión, selección de algoritmos, envío, recepción y resultados | `src/ui/connection_page.py`, `sender_page.py`, `receiver_page.py`, `main_window.py` |
| Servicios | Coordinación de cifrado, validaciones y archivos | `src/services/sender_service.py`, `receiver_service.py`, `validation_service.py`, `file_service.py` |
| Criptografía | Cifrado, hashes, derivación y administración de llaves | `src/crypto/` |
| Red | Cliente y servidor TCP, tramas, MAC e IP local | `src/network/` |
| Modelos | Paquete binario e información del destino | `src/models/packet.py`, `transfer.py` |
| Configuración | Límites, puerto, errores | `src/utils/` |

```mermaid
flowchart LR
  A[Interfaz emisor] --> B[SenderService]
  B --> C[Criptografía y hashes]
  B --> D[SenderClient]
  D <-->|TCP v2| E[ReceiverServer]
  E --> F[ReceiverService]
  F --> G[Validación y descifrado]
  F --> H[FileService]
  F --> I[Interfaz receptor]
```

## 3. Flujo de datos

El emisor obtiene la MAC mediante ARP/vecinos y solicita la llave pública. La interfaz exige confirmar la huella antes de habilitar el destino para envío. El servicio calcula el hash original, genera un secreto aleatorio de sesión y construye el paquete cifrado y autenticado. El receptor verifica los hashes, recupera el secreto con su llave privada, descifra y valida el paquete antes de guardar el contenido definitivo.

## 4. Ciclo de vida y almacenamiento

Las llaves RSA y ECC se generan al crear ReceiverService y permanecen en memoria durante su ciclo de vida normal. El secreto de sesión es nuevo para cada paquete. Los archivos cifrados temporales se escriben en `received/.pendientes/` con nombres UUID; el bloque finally intenta eliminarlos. Los archivos recuperados se guardan en `received/` con creación exclusiva y sufijos numéricos ante duplicados. No se borran los originales del emisor. El borrado normal no equivale a borrado forense seguro.

## 5. Fronteras de confianza

La red y los paquetes entrantes se consideran no confiables. La huella se compara fuera del canal TCP; la MAC solo identifica una interfaz observada en la LAN. El equipo receptor y su almacenamiento deben protegerse con controles del sistema operativo. No existe aislamiento frente a malware local ni cifrado del archivo definitivo en reposo.
