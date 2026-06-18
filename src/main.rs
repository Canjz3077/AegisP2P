// Mis dependencias para cifrado, curvas elipticas y conexiones de red
use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce
};
use rand::RngCore;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use x25519_dalek::{EphemeralSecret, PublicKey};

// Errores controlados por si algo falla
#[derive(Debug)]
pub enum ProtocolError {
    CryptoCoreFailure,    // Fallo el motor criptografico interno
    InvalidNetworkFrame,  // El paquete que llego de la red esta incompleto o roto
    IntegrityCheckFailed, // Alguien altero los datos en el camino 
    NetworkWriteFailure,  // No se pudieron enviar los bytes por el socket TCP
    NetworkReadFailure,   // Fallo la lectura del buffer de red
    KeyExchangeFailure,   // Error critico durante el acuerdo de llaves publicas
}

// Funcion para cifrar los datos y pegarles el Nonce de 12 bytes al inicio de la trama
pub fn encapsular_y_cifrar(
    payload: &[u8],
    cipher: &Aes256Gcm,
) -> Result<Vec<u8>, ProtocolError> {
    // Generamos un Nonce aleatorio para que el trafico cambie siempre en la red
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Ciframos el mensaje puro con AES-256-GCM
    let mut cuerpo_cifrado = cipher
        .encrypt(nonce, payload)
        .map_err(|_| ProtocolError::CryptoCoreFailure)?;

    // Reservamos el espacio exacto en memoria RAM para armar el paquete
    let mut paquete_red = Vec::with_capacity(12 + cuerpo_cifrado.len());
    
    // Metemos primero el Nonce
    paquete_red.extend_from_slice(&nonce_bytes);
    
    // Pegamos atras el cuerpo cifrado para que viaje todo junto por el socket
    paquete_red.append(&mut cuerpo_cifrado);

    Ok(paquete_red)
}

// Funcion para recibir el paquete de la red, extraer el Nonce y descifrar la data real
pub fn desencapsular_y_descifrar(
    paquete_red: &[u8],
    cipher: &Aes256Gcm,
) -> Result<Vec<u8>, ProtocolError> {
    // Si el paquete no mide ni 12 bytes es basura o un ataque, cortamos de golpe
    if paquete_red.len() < 12 {
        return Err(ProtocolError::InvalidNetworkFrame);
    }

    // Separamos los primeros 12 bytes del resto
    let (nonce_bytes, cuerpo_cifrado) = paquete_red.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);

    // Desciframos. Si un solo bit fue modificado en la red, esto rechaza el paquete
    let datos_limpios = cipher
        .decrypt(nonce, cuerpo_cifrado)
        .map_err(|_| ProtocolError::IntegrityCheckFailed)?;

    Ok(datos_limpios)
}

// Funcion para procesar el trafico entrante en un bucle continuo sin colapsar la red
fn manejar_cliente(mut stream: TcpStream, cipher: Aes256Gcm) {
    let mut buffer = [0u8; 1024];
    println!("\n[+] Canal cifrado establecido. Esperando transmisiones remotas...");

    loop {
        // Leemos los bytes crudos del socket TCP en tiempo real
        match stream.read(&mut buffer) {
            Ok(0) => {
                println!("[-] El nodo remoto cerro la conexion.");
                break;
            }
            Ok(bytes_leidos) => {
                // Desciframos el buffer recibido de forma segura y silenciosa
                if let Ok(datos) = desencapsular_y_descifrar(&buffer[..bytes_leidos], &cipher) {
                    if let Ok(texto) = String::from_utf8(datos) {
                        println!("\n[Mensaje Cifrado Recibido]: {}", texto);
                    }
                } else {
                    println!("\n[ALERTA]: Error de integridad o paquete corrupto detectado.");
                }
            }
            Err(_) => break,
        }
    }
}

fn main() {
    println!("=== PROTOCOLO P2P CRIPTOGRAFICO (ECDH + AES-GCM) ===");
    println!("1. Actuar como Servidor (Escuchar conexiones)");
    println!("2. Actuar como Cliente (Conectar y transmitir)");
    print!("Selecciona una opcion (1 o 2): ");
    io::stdout().flush().unwrap();

    let mut opcion = String::new();
    io::stdin().read_line(&mut opcion).unwrap();
    let opcion = opcion.trim();

    // Generamos la llave privada efimera del nodo local
    let llave_secreta_local = EphemeralSecret::random_from_rng(&mut OsRng);
    // Derivamos la llave publica correspondiente para compartirla
    let llave_publica_local = PublicKey::from(&llave_secreta_local);

    if opcion == "1" {
        // Abrimos el puerto local 9999 de nuestra maquina para escuchar conexiones
        let listener = TcpListener::bind("127.0.0.1:9999").unwrap();
        println!("[*] Servidor P2P activo en el puerto 9999. Esperando enlace...");
        
        if let Ok((mut stream, _)) = listener.accept() {
            println!("[+] Conexion TCP entrante detectada. Iniciando intercambio ECDH...");

            // Paso A: Enviamos nuestros 32 bytes publicos al cliente
            stream.write_all(llave_publica_local.as_bytes()).unwrap();

            // Paso B: Leemos los 32 bytes publicos que nos manda el cliente
            let mut buffer_publico_remoto = [0u8; 32];
            stream.read_exact(&mut buffer_publico_remoto).unwrap();
            let llave_publica_remota = PublicKey::from(buffer_publico_remoto);

            // Matematicamente calculamos el secreto compartido en la RAM
            let secreto_compartido = llave_secreta_local.diffie_hellman(&llave_publica_remota);
            
            // Inicializamos el motor AES-256 usando el secreto compartido como llave simetrica
            let llave_simetrica = aes_gcm::Key::<Aes256Gcm>::from_slice(secreto_compartido.as_bytes());
            let cipher = Aes256Gcm::new(&llave_simetrica);

            println!("[+] Llave simetrica generada de forma segura mediante X25519.");
            manejar_cliente(stream, cipher);
        }
    } else if opcion == "2" {
        // Nos conectamos al puerto 9999 levantado por nuestra otra terminal
        println!("[*] Intentando conectar al nodo local en el puerto 9999...");
        if let Ok(mut stream) = TcpStream::connect("127.0.0.1:9999") {
            println!("[+] Enlace TCP establecido. Intercambiando parametros criptograficos...");

            // Paso A: Leemos los 32 bytes publicos que nos dejo el servidor en el socket
            let mut buffer_publico_remoto = [0u8; 32];
            stream.read_exact(&mut buffer_publico_remoto).unwrap();
            let llave_publica_remota = PublicKey::from(buffer_publico_remoto);

            // Paso B: Le mandamos nuestros 32 bytes publicos para que el servidor haga su calculo
            stream.write_all(llave_publica_local.as_bytes()).unwrap();

            // Matematicamente calculamos el mismo secreto compartido en nuestra RAM
            let secreto_compartido = llave_secreta_local.diffie_hellman(&llave_publica_remota);
            
            // Inicializamos el mismo motor AES-256 de forma independiente
            let llave_simetrica = aes_gcm::Key::<Aes256Gcm>::from_slice(secreto_compartido.as_bytes());
            let cipher = Aes256Gcm::new(&llave_simetrica);

            println!("[+] Llave simetrica generada de forma segura mediante X25519.");
            println!("[+] Enlace establecido con exito. Escribe tus mensajes:");

            // Bucle infinito para capturar lo que escribas en el teclado
            loop {
                let mut entrada = String::new();
                io::stdin().read_line(&mut entrada).unwrap();
                let mensaje = entrada.trim();

                if mensaje == "salir" {
                    break;
                }

                if !mensaje.is_empty() {
                    // Ciframos tu texto antes de mandarlo al cable; Wireshark solo vera basura
                    if let Ok(paquete) = encapsular_y_cifrar(mensaje.as_bytes(), &cipher) {
                        // Mandamos los bytes cifrados por el socket TCP
                        if stream.write_all(&paquete).is_err() {
                            println!("[-] Error al enviar por la red.");
                            break;
                        }
                    }
                }
            }
        } else {
            println!("[-] No se pudo conectar. ¿Esta el servidor activo en otra terminal?");
        }
    } else {
        println!("[-] Opcion no valida. Saliendo del protocolo.");
    }
}