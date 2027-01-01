import type { AuthUiMessageBundle } from "../i18n/messages.ts"

export const es: AuthUiMessageBundle = {
  contactProof: {
    titleEmail: "Primero verifica tu correo",
    titlePhone: "Primero verifica tu número de teléfono",
    description:
      "Esto requiere una dirección verificada. Enviaremos un código a {value} y luego terminarás lo que empezaste.",
  },
  common: {
    continue: "Continuar",
    cancel: "Cancelar",
    back: "Atrás",
    close: "Cerrar",
    save: "Guardar",
    saving: "Guardando...",
    verify: "Verificar",
    verifying: "Verificando...",
    sending: "Enviando...",
    loading: "Cargando...",
    sendCode: "Enviar código",
    resendCode: "Reenviar código",
    resendIn: "Reenviar código en {seconds}s",
    or: "o",
    showPassword: "Mostrar contraseña",
    hidePassword: "Ocultar contraseña",
    copy: "Copiar",
    copied: "Copiado",
    download: "Descargar como .txt",
    goHome: "Ir a la página de inicio",
    verified: "Verificado",
    unverified: "No verificado",
    enabled: "Activado",
    disabled: "Desactivado",
  },
  fields: {
    emailOrPhone: "Correo o teléfono",
    usernameEmailOrPhone: "Usuario, correo o teléfono",
    email: "Correo electrónico",
    emailPlaceholder: "tu@ejemplo.com",
    phone: "Número de teléfono",
    phonePlaceholder: "Introduce el número de teléfono",
    username: "Nombre de usuario",
    password: "Contraseña",
    confirmPassword: "Confirmar contraseña",
    newPassword: "Nueva contraseña",
    verificationCode: "Código de verificación",
    generatePassword: "Generar una contraseña segura aleatoria",
  },
  validation: {
    emailOrPhoneRequired:
      "Introduce tu correo electrónico o número de teléfono",
    usernameEmailOrPhoneRequired:
      "Introduce tu usuario, correo o número de teléfono",
    emailInvalid: "Ingresa un correo válido",
    phoneInvalid: "Ingresa un número de teléfono válido, p. ej. +1234567890",
    usernameRequired: "Nombre de usuario requerido",
    usernameTooShort:
      "El nombre de usuario debe tener al menos {min} caracteres.",
    usernameTooLong: "El nombre de usuario no puede exceder {max} caracteres.",
    passwordRequired: "Ingresa tu contraseña",
    passwordMinLength: "La contraseña debe tener al menos {min} caracteres",
    confirmPasswordRequired: "Por favor confirma tu contraseña",
    passwordsDoNotMatch: "Las contraseñas no coinciden",
  },
  signIn: {
    tabsLabel: "Inicia sesión o crea una cuenta",
    resetRequiredAction: "Restablecer tu contraseña",
    recovered: "Tu cuenta se ha restaurado. Inicia sesión para continuar.",
    title: "Iniciar sesión",
    titleCombined: "Iniciar sesión / Registrarse",
    description: "Inicia sesión o crea una cuenta para continuar",
    descriptionSignIn: "Inicia sesión para continuar",
    submit: "Iniciar sesión",
    forgotPassword: "¿Olvidaste tu contraseña?",
    continueWith: "Continuar con {provider}",
    withPasskey: "Iniciar sesión con una llave de acceso",
    connecting: "Conectando...",
    success: "Sesión iniciada correctamente",
    mfaReauthentication:
      "Tu cuenta ahora exige la autenticación en dos pasos. Vuelve a iniciar sesión para terminar de configurarla.",
  },
  contactSignIn: {
    title: "Inicia sesión o regístrate",
    description:
      "Escribe tu correo o número de teléfono. Te enviaremos un código.",
    codeTitle: "Introduce tu código",
    codeSentTo: "Enviamos un código de 6 dígitos a {destination}.",
    codeWait: "Revisa tu correo. Podrás pedir otro código en {seconds} s.",
    useDifferent: "Usar otro correo o teléfono",
  },
  agreements: {
    signUpTitle: "Crea tu cuenta",
    signUpDescription: "Para terminar de registrarte, lee y acepta:",
    dueTitle: "Revisa nuestros términos",
    dueDescription: "Para continuar, lee y acepta:",
    accept: "He leído y acepto estos documentos",
    agreeTo: "He leído y acepto:",
    required: "Acéptalos para crear tu cuenta",
    createAccount: "Crear cuenta",
    continue: "Aceptar y continuar",
    decline: "Cerrar sesión",
  },
  consent: {
    title: "{client} quiere acceder a tu cuenta",
    through: "A través de su aplicación {client}.",
    wants: "Esto le permitirá:",
    scopes: {
      openid: "Saber quién eres en esta red",
      email: "Ver tu correo verificado",
      phone: "Ver tu teléfono verificado",
      profile: "Ver tu perfil público",
    },
    returnsTo: "Volverás a {host}.",
    privacy: "Política de privacidad",
    terms: "Términos",
    allow: "Permitir",
    deny: "Cancelar",
  },
  passkeyOffer: {
    title: "Inicia sesión más rápido la próxima vez",
    description:
      "Añade una llave de acceso para iniciar sesión con tu huella, tu cara o el bloqueo de pantalla, sin código.",
    add: "Añadir una llave de acceso",
    skip: "Ahora no",
    window: "Tu navegador añade llaves de acceso en una ventana nueva.",
    openWindow: "Continuar en una ventana nueva",
  },
  register: {
    passwordHint: "Usa al menos {min} caracteres.",
    complete: "Tu cuenta está lista. Inicia sesión para continuar.",
    title: "Crear cuenta",
    submit: "Registrarse",
    signUpWith: "Registrarse con {provider}",
    legalPrefix: "Al registrarte, aceptas nuestros",
    terms: "términos de servicio",
    privacy: "política de privacidad",
    and: "y",
  },
  verify: {
    cancelBody:
      "Esto elimina tu registro pendiente de {identifier} para que puedas empezar de nuevo.",
    title: "Verifica tu cuenta",
    titleEmail: "Verifica tu correo",
    titlePhone: "Verifica tu teléfono",
    pleaseVerify: "Por favor verifica tu cuenta para continuar.",
    codeSentTo: "Enviamos un código de verificación a {destination}.",
    instructions:
      "Por favor ingresa el código a continuación para completar tu registro.",
    submitEmail: "Verificar correo",
    submitPhone: "Verificar teléfono",
    didntReceive: "¿No recibiste el código?",
    resend: "Reenviar",
    codeSent: "¡Código de verificación enviado! Por favor revisa tus mensajes.",
    verifying: "Verificando...",
    success: "¡Verificado!",
    successSignedIn: "¡Verificado e iniciado sesión exitosamente!",
    errorTitle: "Error de verificación",
    cancelRegistration: "Cancelar registro",
    keepRegistration: "Mantener registro",
    cancelConfirmTitle: "¿Cancelar registro?",
  },
  resetPassword: {
    backToSignIn: "Volver a iniciar sesión",
    requestNewLink: "Solicitar un nuevo enlace",
    requestTitle: "Restablecer contraseña",
    requestDescription:
      "Ingresa tu correo o número de teléfono y te enviaremos un enlace para restablecerla.",
    requestEmailDescription:
      "Introduce tu correo y te enviaremos un enlace para restablecer la contraseña.",
    emailOnly:
      "Introduce tu correo electrónico. Aquí no sirven el nombre de usuario ni el teléfono.",
    emailOrPhoneOnly:
      "Introduce tu correo o número de teléfono. Aquí no sirve el nombre de usuario.",
    sendLink: "Enviar enlace",
    emailSentTitle: "Revisa tu correo",
    emailSentDescription:
      "Hemos enviado instrucciones para restablecer la contraseña a tu correo. Sigue el enlace para crear una nueva contraseña.",
    smsSentTitle: "Revisa tus mensajes",
    smsSentDescription:
      "Te enviamos instrucciones para restablecer la contraseña a tu teléfono por SMS. Sigue el enlace para establecer una nueva contraseña.",
    title: "Restablecer contraseña",
    instructions:
      "Ingresa el código de verificación enviado a tu correo o teléfono, luego elige una nueva contraseña.",
    submit: "Restablecer contraseña",
    successTitle: "Contraseña restablecida exitosamente",
    successDescription:
      "Tu contraseña se actualizó. Ya puedes iniciar sesión con ella.",
    errorTitle: "Error al restablecer contraseña",
    invalidLink:
      "Este enlace para restablecer la contraseña no es válido o ha caducado. Solicita uno nuevo.",
  },
  twoFactor: {
    challengeTitle: "Confirma que eres tú",
    codePrompt: "Introduce el código 2FA enviado a tu {method}.",
    codePromptTotp:
      "Introduce el código de 6 dígitos de tu aplicación de autenticación.",
    backupPrompt: "Ingresa uno de tus códigos de respaldo para continuar.",
    backupPlaceholder: "Introduce el código de respaldo",
    useBackup: "Usar un código de respaldo",
    useCode: "Usar un código de verificación",
    enrollmentRequired:
      "Debes configurar la autenticación de dos factores para terminar de iniciar sesión.",
    methods: {
      email: "Correo electrónico",
      sms: "SMS",
      totp: "Aplicación de autenticación",
    },
    hints: {
      email: "Te enviaremos un código a tu correo electrónico.",
      sms: "Te enviaremos un código por SMS.",
      totp: "Genera códigos en una app como Google Authenticator.",
    },
    scanQr:
      "Abre tu aplicación de autenticación y escanea este código. En Microsoft Authenticator, elige + → Otra cuenta.",
    openInAuthenticator: "Abrir en la aplicación de autenticación",
    deviceSetupHint:
      "Tu dispositivo elige qué aplicación se abre. Para usar un autenticador concreto, ábrelo y escanea el código QR.",
    showSetupKey: "Mostrar la clave de configuración manual",
    hideSetupKey: "Ocultar la clave de configuración manual",
    enterSecretManually: "O introduce la clave manualmente",
    backupCodes: "Códigos de respaldo",
    backupCodesDescription:
      "Guarda estos códigos en un lugar seguro. Cada código se puede usar una vez si pierdes el acceso a tu método de verificación.",
  },
  stepUp: {
    title: "Confirma que eres tú",
    description:
      "Vuelve a autenticarte antes de guardar este cambio en la cuenta.",
    withProvider: "Usar {provider}",
    withPasskey: "Usar una llave de acceso",
    withWallet: "Usar tu billetera",
    confirming: "Confirmando...",
    failed: "La reautenticación falló.",
    noMethods:
      "No hay métodos de reautenticación disponibles para esta cuenta.",
    chooseMethod: "Verificar con",
    methodPassword: "Contraseña",
    totpPrompt: "Introduce el código de 6 dígitos de tu app de autenticación.",
    sendPrompt: "Enviaremos un código de un solo uso a tu {method}.",
    codeSentTo: "Introduce el código que enviamos a {destination}.",
    sendTo: "Enviaremos un código de un solo uso a {destination}.",
    yourPhone: "tu número de teléfono",
    backupPrompt: "Introduce uno de tus códigos de respaldo sin usar.",
    useBackup: "Usar un código de respaldo",
    useCode: "Usar un código de verificación",
    providerPrompt: "Te llevaremos a {provider} y te traeremos de vuelta aquí.",
    submit: "Confirmar",
  },
  account: {
    logout: "Cerrar sesión",
    contact: {
      change: "Cambiar",
      add: "Añadir",
      verify: "Verificar",
      codeSentTo: "Introduce el código que enviamos a {value}.",
      codeBurned:
        "Ese código ya no se puede usar. Envía un código nuevo para continuar.",
      sendNewCode: "Enviar un código nuevo",
      phoneHint: "Incluye el prefijo del país, p. ej. +34 612 345 678.",
      noneSet: "No establecido",
    },
    email: {
      title: "Correo electrónico",
      changeDescription:
        "Introduce tu nuevo correo electrónico. Te enviaremos un código para confirmarlo.",
      newEmail: "Nueva dirección de correo",
      confirmChange: "Confirmar cambio",
      changed: "¡Tu correo ha sido actualizado exitosamente!",
      unchanged: "El nuevo correo es igual al correo actual.",
    },
    phone: {
      title: "Número de teléfono",
      remove: "Quitar",
      removeTitle: "¿Quitar el número de teléfono?",
      removeDescription:
        "{value} ya no podrá iniciar sesión, recibir códigos ni recuperar esta cuenta.",
      verify: "Verificar teléfono",
      verified: "¡Número de teléfono verificado!",
      unchanged: "El nuevo número de teléfono es igual al actual.",
    },
    password: {
      none: "ninguna",
      title: "Contraseña",
      changeTitle: "Cambiar contraseña",
      setTitle: "Establecer contraseña",
      changeDescription:
        "Cambia la contraseña de tu cuenta. La nueva contraseña debe ser distinta de la actual.",
      setDescription:
        "Establece una contraseña para poder iniciar sesión también con tu correo y contraseña.",
      submit: "Actualizar contraseña",
      changed: "¡Contraseña actualizada exitosamente!",
      set: "¡Contraseña establecida exitosamente!",
    },
    providers: {
      title: "Opciones de inicio de sesión vinculadas",
      add: "Vincular un inicio de sesión social",
      available: "Elige un inicio de sesión para vincularlo a tu cuenta.",
      allLinked:
        "Ya están vinculados todos los inicios de sesión sociales disponibles.",
      noneLinked: "Aún no hay inicios de sesión sociales vinculados.",
      linkWith: "Vincular con {provider}",
      linked: "Vinculada",
      notLinked: "No vinculada",
      linking: "Vinculando...",
      unlink: "Desvincular",
      unlinking: "Desvinculando...",
      unlinkConfirmTitle: "¿Desvincular {provider}?",
      unlinkConfirmDescription:
        "No podrás iniciar sesión con {provider} hasta que lo vuelvas a vincular.",
      lastMethodHint:
        "Añade una contraseña o vincula otra opción de inicio de sesión antes de desvincular esta.",
    },
    wallet: {
      title: "Billetera Solana",
      notLinked: "Ninguna billetera vinculada",
      linked: "Vinculada: {address}",
      verificationRequired:
        "Importada: {address}. Verifica la propiedad para usar esta billetera.",
      link: "Vincular billetera",
      linking: "Vinculando...",
      verify: "Verificar billetera",
      verifying: "Verificando...",
      unlink: "Desvincular billetera",
      unlinking: "Desvinculando...",
      unlinkConfirm:
        "¿Seguro que quieres desvincular esta billetera de tu cuenta?",
      notConnected: "Primero conecta una billetera.",
      unsupported: "Esta billetera no puede firmar mensajes.",
    },
    twoFactor: {
      title: "Autenticación en dos pasos",
      description:
        "Pide un segundo paso al iniciar sesión para que una contraseña robada no sea suficiente.",
      on: "Activada",
      off: "Desactivada",
      requiredByPolicy:
        "La política de tu cuenta exige la autenticación en dos pasos. Mantén al menos un método de verificación.",
      default: "Predeterminado",
      makeDefault: "Hacer predeterminado",
      remove: "Quitar",
      removeTitle: "¿Quitar {method}?",
      removeDescription:
        "Ya no podrás verificar inicios de sesión con este método.",
      add: "Añadir un método",
      enable: "Activar",
      chooseMethod: "Elige un método de verificación",
      confirmTotp:
        "Introduce el código de 6 dígitos que muestra la app para terminar.",
      codeSentTo: "Introduce el código que enviamos a {destination}.",
      yourEmail: "tu correo electrónico",
      activate: "Activar",
      disable: "Desactivar",
      disableTitle: "¿Desactivar la autenticación en dos pasos?",
      disableDescription:
        "Se quitarán todos los métodos de verificación y códigos de respaldo. Solo tu contraseña protegerá tu cuenta.",
      backupTitle: "Códigos de respaldo",
      backupRemaining: "Quedan {count} códigos sin usar",
      regenerate: "Generar códigos nuevos",
      regenerateTitle: "¿Generar nuevos códigos de respaldo?",
      regenerateDescription:
        "Tus códigos de respaldo actuales dejarán de funcionar de inmediato.",
    },
    connectedApps: {
      title: "Aplicaciones conectadas",
      description:
        "Sitios y aplicaciones en los que inicias sesión con esta cuenta.",
      since: "Conectada el {date}",
      disconnect: "Desconectar",
      confirmTitle: "¿Desconectar {app}?",
      confirmDescription:
        "{app} pierde el acceso a tu cuenta y se cierra tu sesión allí. Tus compras allí no cambian.",
    },
    sessions: {
      title: "Sesiones activas",
      description: "Dispositivos con sesión iniciada en tu cuenta.",
      current: "Este dispositivo",
      lastActive: "Última actividad {time}",
      revoke: "Cerrar sesión",
      revokeAll: "Cerrar todas las demás sesiones",
      revokeSelected: "Cerrar las seleccionadas ({count})",
      selectSession: "Seleccionar {device}",
      unknownDevice: "Dispositivo desconocido",
      device: "{browser} en {os}",
      signedIn: "Sesión iniciada {time}",
      noOthers: "No has iniciado sesión en ningún otro lugar.",
    },
    signInKeys: {
      title: "Llaves de acceso y claves de dispositivo",
      description:
        "Usa una llave de acceso en tu dispositivo o una llave de seguridad FIDO2. Verifica tu identidad con PIN o biometría.",
      addPasskey: "Agregar llave de acceso",
      none: "Aún no hay llaves de acceso ni claves de dispositivo.",
      passkey: "Llave de acceso",
      deviceKey: "Clave de dispositivo",
      current: "Este dispositivo",
      added: "Agregada {time}",
      lastUsed: "Último uso {time}",
      rename: "Cambiar nombre",
      label: "Nombre",
      remove: "Quitar",
      removeTitle: "¿Quitar {name}?",
      removeDescription: "Ya no podrás iniciar sesión con ella.",
    },
    delete: {
      title: "Eliminar cuenta",
      dangerZone: "Zona de peligro",
      description:
        "Puedes restaurar tu cuenta durante 30 días iniciando sesión. Después se eliminará definitivamente.",
      warningAccess:
        "Si eliminas tu cuenta, perderás el acceso a ella y a cualquier suscripción que hayas comprado.",
      warningPermanent: "Después de 30 días no podrás recuperar tu cuenta.",
      confirmHint: "Para confirmar, escribe {word} en el campo de abajo.",
      confirmLabel: "Confirmación",
      confirmWord: "ELIMINAR",
      submit: "Eliminar cuenta",
      success: "Tu cuenta ha sido eliminada.",
    },
  },
  challenge: {
    codeSentTo: "Enviamos un código a {destination}.",
    codeResent: "Hay un código nuevo en camino.",
    codeBurned:
      "Ese código caducó o no se puede volver a usar. Envía un código nuevo para continuar.",
    sendNewCode: "Enviar un código nuevo",
    useFactor: "Usar {method} en su lugar",
  },
  newDevice: {
    title: "Dispositivo nuevo",
    description:
      "Para terminar de iniciar sesión en este dispositivo, introduce el código que enviamos a {destination}.",
  },
  enrollment: {
    startPasskey: "Configurar una llave de acceso o de seguridad",
    passkeyHint:
      "Usa tu dispositivo o una llave de seguridad con PIN o biometría. No hace falta otro código de inicio de sesión.",
    title: "Configura la autenticación en dos pasos",
    chooseMethod: "Elige cómo recibirás los códigos de inicio de sesión.",
    startTotp: "Configurar autenticador",
    totpPrompt:
      "Luego introduce el código de 6 dígitos de la app para terminar.",
    codeSentPrompt:
      "Introduce el código que enviamos para terminar la configuración.",
    noMethod:
      "No hay ningún método de dos pasos disponible para esta cuenta. Contacta con soporte.",
    secretLabel: "Clave de configuración",
  },
  backupCodes: {
    title: "Guarda tus códigos de respaldo",
    signedIn:
      "Has iniciado sesión. Guarda estos códigos en un lugar seguro: cada uno funciona una vez si pierdes el acceso a tu método de verificación.",
    acknowledge: "He guardado mis códigos de respaldo",
    fileHeader: "Códigos de respaldo. Cada código se puede usar una vez.",
  },
  recovery: {
    title: "¿Restaurar tu cuenta?",
    description:
      "Esta cuenta fue eliminada y aún puede restaurarse. Se eliminará definitivamente {when}, el {date}.",
    confirm: "Restaurar cuenta",
  },
  setup: {
    title: "Configura la cuenta de propietario",
    description:
      "Nadie administra este servidor todavía. La cuenta que crees aquí será su propietaria y podrá invitar a los demás.",
    missingLink:
      "Abre el enlace de configuración del registro del servidor. Funciona una vez, durante 24 horas; quien opera el servidor puede emitir uno nuevo.",
    submit: "Crear cuenta de propietario",
    mfaNote:
      "A continuación protegerás la cuenta con un segundo paso de inicio de sesión.",
  },
  invitation: {
    title: "Te han invitado",
    signUpDescription:
      "Crea tu cuenta para aceptar la invitación, o inicia sesión si ya tienes una.",
    signInDescription:
      "Inicia sesión o crea una cuenta y luego acepta la invitación.",
    contactDescription:
      "Escribe tu correo o número de teléfono para iniciar sesión o crear tu cuenta. Te enviaremos un código.",
    useCode: "Continuar con un código por correo o teléfono",
    usePassword: "Usar una contraseña",
    acceptDescription: "Acepta para unirte con el rol al que te invitaron.",
    accept: "Aceptar invitación",
    accepted: "Invitación aceptada",
    joinedAs: "Te uniste como {role}.",
    unproven:
      "{address} aún no está verificada: este servidor no pudo enviarle un código. Puedes verificarla más tarde desde tu cuenta.",
    missingLink:
      "Este enlace de invitación está incompleto. Ábrelo de nuevo desde tu correo o pide uno nuevo.",
  },
  callback: {
    completing: "Completando el inicio de sesión…",
    errorTitle: "Error al iniciar sesión",
  },
  oauth: {
    framedTitle: "Continúa a {client} en una ventana nueva",
    framed:
      "Por tu seguridad, el inicio de sesión y el permiso de acceso se hacen en su propia ventana, no dentro de otro sitio.",
    openWindow: "Continuar en una ventana nueva",
    signInTo: "Inicia sesión para continuar en {client}",
    continuing: "Continuando a {client}…",
  },
  solana: {
    provider: "Solana",
    errors: {
      not_connected: "Conecta una billetera para continuar.",
      unsupported: "Esta billetera no puede firmar mensajes.",
      rejected: "Se rechazó la solicitud de firma.",
      invalid_signature: "La billetera devolvió una firma no válida.",
      busy: "La billetera está ocupada. Inténtalo de nuevo.",
    },
  },
  errors: {
    agreement_required: "Acepta los términos para continuar.",
    deletion_refused: "Esta cuenta aún no se puede eliminar.",
    consent_revocation_refused: "Esta aplicación aún no se puede desconectar.",
    phone_country_not_allowed:
      "No se pueden enviar mensajes de texto a números de este país.",
    phone_number_not_allowed:
      "No se pueden enviar mensajes de texto a este número. Usa un número móvil o tu correo electrónico.",
    captcha_failed:
      "Completa la verificación de que no eres un robot e inténtalo de nuevo.",
    captcha_unavailable:
      "La verificación de que no eres un robot no está disponible ahora. Inténtalo de nuevo en un momento.",
    authorization_request_not_found:
      "Esta solicitud de inicio de sesión ha caducado. Vuelve a la aplicación e inténtalo de nuevo.",
    network_error:
      "No se pudo conectar con el servidor. Comprueba tu conexión e inténtalo de nuevo.",
    server_unavailable:
      "El servidor no responde en este momento. Inténtalo de nuevo en unos instantes.",
    popup_blocked:
      "Se bloqueó la ventana de inicio de sesión. Permite las ventanas emergentes e inténtalo de nuevo.",
    popup_closed: "Se cerró la ventana de inicio de sesión.",
    popup_timeout: "La ventana de inicio de sesión caducó. Inténtalo de nuevo.",
    session_changed: "Tu sesión cambió en otra pestaña. Inténtalo de nuevo.",
    generic: "Algo salió mal. Inténtalo de nuevo.",
    "2fa_enrollment_required":
      "Debes configurar la autenticación de dos factores para terminar de iniciar sesión.",
    "2fa_factor_exists":
      "Ya hay un método de dos factores configurado. Elimínalo antes de agregar otro.",
    "2fa_method_unavailable": "Ese método de dos factores no está disponible.",
    "2fa_required": "Se requiere autenticación de dos factores.",
    "2fa_required_by_policy":
      "La política de tu cuenta exige la autenticación en dos pasos. Mantén al menos un segundo factor configurado.",
    access_denied: "Se canceló el inicio de sesión.",
    account_authority_escalation:
      "No tienes un rango superior al de esa cuenta.",
    account_disabled: "Esta cuenta está deshabilitada.",
    account_exists_link_required:
      "Ya existe una cuenta con este correo. Inicia sesión y vincula el proveedor desde la página de tu cuenta.",
    account_recovery_expired:
      "El periodo de recuperación de la cuenta ha terminado.",
    account_recovery_required:
      "Confirma la recuperación de la cuenta antes de iniciar sesión.",
    address_mismatch: "La dirección no coincide.",
    address_required: "Se requiere una dirección.",
    api_key_expired: "La clave de API ha caducado.",
    api_key_invalid: "La clave de API no es válida.",
    api_key_not_found: "No se encontró la clave de API.",
    api_key_revoked: "La clave de API fue revocada.",
    auth_required_for_link: "Inicia sesión antes de vincular un proveedor.",
    authentication_failed: "La autenticación falló.",
    bad_audience: "No se acepta la audiencia del token.",
    bad_issuer: "El emisor del token no es de confianza.",
    bootstrap_database_not_empty:
      "La base de datos no está vacía; se rechazó el bootstrap.",
    cannot_remove_last_contact:
      "Verifica una dirección de correo electrónico antes de eliminar tu número de teléfono.",
    cannot_target_self: "No puedes realizar esta acción sobre ti mismo.",
    cannot_unlink_last_login_method:
      "No puedes desvincular tu último método de inicio de sesión.",
    challenge_expired: "Tu sesión de verificación expiró. Empieza de nuevo.",
    challenge_mismatch: "La autenticación falló.",
    challenge_not_found: "Tu sesión de verificación expiró. Empieza de nuevo.",
    code_expired:
      "Ese código caducó o no se puede volver a usar. Envía un código nuevo.",
    confirmation_wrong_token_type:
      "Este tipo de token no admite una reclamación de confirmación.",
    consent_required: "Permite que esta aplicación continúe.",
    contact_not_verified:
      "El correo electrónico o el número de teléfono no está verificado.",
    device_keys_disabled: "Las claves de dispositivo están deshabilitadas.",
    email_already_verified: "Tu correo electrónico ya está verificado.",
    email_delivery_failed:
      "No pudimos enviar el correo de verificación. Inténtalo de nuevo o contacta con soporte.",
    email_in_use: "Este correo electrónico ya está en uso.",
    email_unavailable: "El correo no está disponible en este momento.",
    entitlement_filter_unavailable:
      "El filtrado por derechos no está disponible.",
    event_cursor_expired:
      "Este cursor de eventos ya no se conserva. Vuelve a sincronizar desde el estado actual.",
    event_kind_removed:
      "El filtro kind se eliminó: filtra los eventos con type, una vez por tipo de evento.",
    external_invites_disabled:
      "Los enlaces de invitación están deshabilitados.",
    forbidden: "No tienes permiso para hacer eso.",
    group_conflict:
      "El id del grupo pertenece a un grupo eliminado o a un grupo de otra persona.",
    group_not_found: "No se encontró el grupo.",
    insufficient_authority: "No tienes autoridad para esta operación.",
    internal_error: "Algo salió mal de nuestro lado. Inténtalo de nuevo.",
    invalid_2fa_method: "El método de dos factores no es válido.",
    invalid_address: "La dirección no es válida.",
    invalid_bootstrap_manifest: "El manifiesto de bootstrap no es válido.",
    invalid_challenge: "Tu sesión 2FA es inválida o ha expirado.",
    invalid_code: "Código de verificación inválido.",
    invalid_confirmation: "La reclamación de confirmación no es válida.",
    invalid_credentials: "Correo o contraseña incorrectos.",
    invalid_domain: "La autenticación falló.",
    invalid_email: "Ingresa un correo electrónico válido.",
    invalid_expiry: "La caducidad no es válida.",
    invalid_id_token: "El ID token no es válido o ha caducado.",
    invalid_identifier:
      "Ingresa un correo electrónico o número de teléfono válido.",
    invalid_invite: "La invitación no es válida.",
    invalid_link: "Este enlace no es válido o ha expirado.",
    invalid_message_encoding: "La codificación del mensaje no es válida.",
    invalid_oauth_client: "Los metadatos del cliente OAuth no son válidos.",
    invalid_password: "Contraseña incorrecta. Inténtalo de nuevo.",
    invalid_phone_number: "Ingresa un número de teléfono válido.",
    invalid_preferred_language: "El idioma preferido no es válido.",
    invalid_provider: "Ese proveedor de inicio de sesión no es compatible.",
    invalid_remote_application: "La aplicación remota no es válida.",
    invalid_request:
      "Solicitud inválida. Revisa los datos e inténtalo de nuevo.",
    invalid_signature: "La firma de la billetera no es válida.",
    invalid_signature_encoding: "La codificación de la firma no es válida.",
    invalid_state: "La sesión de inicio no es válida. Inténtalo de nuevo.",
    invalid_tenant_slug:
      "Un nombre de tenant usa letras minúsculas, dígitos y guiones, empieza y termina con una letra o un dígito, y tiene como máximo 63 caracteres.",
    invalid_timestamp: "Tu sesión de verificación expiró. Empieza de nuevo.",
    invalid_token: "El token de autenticación no es válido.",
    invalid_ui: "El parámetro ui no es válido.",
    invalid_until: "El valor until no es válido.",
    invitation_expired: "La invitación ha caducado.",
    invitation_not_found: "No se encontró la invitación.",
    invitation_revoked: "La invitación fue revocada.",
    invitations_disabled: "Las invitaciones están deshabilitadas.",
    issuer_keys_unavailable:
      "Las claves de firma del emisor del token no están disponibles temporalmente.",
    last_owner: "No se puede quitar al último propietario.",
    method_not_allowed: "Ese método no está permitido en esta ruta.",
    missing_audience: "El token no tiene audiencia.",
    missing_client_id: "El token no indica ningún cliente.",
    missing_exp: "El token no tiene caducidad.",
    missing_fields: "Completa todos los campos obligatorios.",
    missing_kid: "El token no indica ninguna clave.",
    missing_name: "Se requiere un nombre.",
    missing_session_id: "Se requiere un id de sesión.",
    missing_sid_claim: "El token no tiene sesión.",
    missing_sub: "El token no tiene sujeto.",
    missing_token_typ: "El token no tiene tipo.",
    name_admission_refused: "Se rechazó ese nombre.",
    no_session: "No hay ninguna sesión iniciada.",
    not_found: "No se encontró el recurso solicitado.",
    not_implemented: "No implementado.",
    oauth_client_limit_reached:
      "El grupo ha registrado el máximo de clientes OAuth permitido.",
    oauth_client_not_found: "No se encontró el cliente OAuth.",
    oauth_consent_not_found: "No has conectado esa aplicación.",
    oauth_grant_refused: "Se rechazó la autorización.",
    oidc_begin_failed:
      "No se pudo iniciar el inicio de sesión con el proveedor.",
    oidc_exchange_failed:
      "No se pudo completar el inicio de sesión con el proveedor.",
    origin_not_allowed: "El origen de la solicitud no está permitido.",
    passkey_clone_detected: "Parece que la llave de acceso se ha clonado.",
    passkey_not_found: "No se encontró la llave de acceso.",
    passkey_required:
      "Esta cuenta inicia sesión con una llave de acceso. Usa tu llave de acceso para continuar.",
    passkey_user_verification_required:
      "La llave de acceso debe verificar al usuario.",
    captcha_required:
      "Completa la verificación de que no eres un robot e inténtalo de nuevo.",
    password_compromised:
      "Esta contraseña ha aparecido en una filtración de datos conocida. Elige una contraseña diferente.",
    password_contains_identifier:
      "La contraseña no puede contener tu nombre de usuario ni tu correo.",
    password_reset_email_sent:
      "Por tu seguridad, elige una nueva contraseña. Te hemos enviado un correo electrónico.",
    password_reset_required:
      "Es necesario restablecer tu contraseña antes de poder iniciar sesión.",
    password_reset_support_required:
      "Por tu seguridad, debes restablecer tu contraseña antes de iniciar sesión, pero tu cuenta no tiene una dirección de correo registrada. Ponte en contacto con soporte.",
    password_reused:
      "Elige una nueva contraseña que sea diferente a tu contraseña actual.",
    password_too_common:
      "Esta contraseña es demasiado común. Elige una menos predecible.",
    password_too_long: "La contraseña es demasiado larga.",
    password_too_short: "La contraseña debe tener al menos 8 caracteres.",
    passwordless_disabled:
      "El inicio de sesión sin contraseña está deshabilitado.",
    phone_already_verified: "Tu número de teléfono ya está verificado.",
    phone_in_use: "Este número de teléfono ya está en uso.",
    phone_number_must_be_e164:
      "Ingresa el número en formato internacional, p. ej. +1234567890.",
    phone_number_required: "Se requiere un número de teléfono.",
    provider_already_linked:
      "Esta cuenta del proveedor ya está vinculada a otro usuario.",
    provider_change_requires_unlink:
      "Desvincula la cuenta actual antes de vincular otra.",
    provider_error: "El proveedor devolvió un error. Inténtalo de nuevo.",
    provider_not_linked: "Ese proveedor no está vinculado.",
    provider_unavailable:
      "El proveedor de inicio de sesión no está disponible temporalmente. Inténtalo de nuevo en breve.",
    rate_limited: "Demasiados intentos. Inténtalo de nuevo más tarde.",
    rate_limited_in: "Demasiados intentos. Inténtalo de nuevo en {time}.",
    remote_application_issuer_conflict:
      "Ese emisor ya pertenece a otra aplicación remota.",
    remote_application_not_found: "No se encontró la aplicación remota.",
    reserved_issuer: "Ese emisor está reservado.",
    role_assignment_escalation: "Ese rol otorga una autoridad que no tienes.",
    role_exists: "El grupo ya tiene un rol con ese nombre.",
    role_limit_reached: "El grupo ha definido el máximo de roles permitido.",
    role_not_assignable: "El rol no se puede asignar en este grupo.",
    role_not_editable: "Solo se puede cambiar un rol definido por el grupo.",
    role_not_found: "No se encontró el rol.",
    sender_proof_required: "El token requiere una prueba del remitente.",
    server_busy: "El servidor está ocupado. Inténtalo de nuevo en un momento.",
    tenant_conflict: "Un tenant con este ID ya tiene otro nombre.",
    tenant_name_taken: "Ese nombre de tenant ya está en uso.",
    token_not_yet_valid: "El token todavía no es válido.",
    too_many_accounts:
      "Demasiadas cuentas han iniciado sesión desde este dispositivo hoy. Inténtalo de nuevo más tarde.",
    too_many_devices:
      "Demasiados dispositivos nuevos han iniciado sesión en esta cuenta hoy. Inténtalo más tarde o desde un dispositivo que ya hayas usado.",
    registration_disabled: "El registro está deshabilitado en este momento.",
    rename_rate_limited:
      "Demasiados cambios de nombre de usuario. Inténtalo más tarde.",
    renames_disabled: "Los cambios de nombre de usuario están deshabilitados.",
    session_revoked: "Tu sesión terminó. Inicia sesión de nuevo.",
    setup_link_invalid:
      "Este enlace de configuración no es válido, ya se usó o caducó. Pide uno nuevo a quien opera el servidor.",
    single_tenant:
      "Esta implementación tiene un solo tenant. Para tener más se necesita el modo multitenant.",
    sms_delivery_failed:
      "No pudimos enviar el mensaje de texto de verificación. Prueba con el correo electrónico o contacta con soporte.",
    sms_unavailable:
      "El SMS no está disponible actualmente. Usa el correo electrónico en su lugar.",
    step_up_required: "Confirma que eres tú para continuar.",
    token_expired: "Tu sesión expiró. Inicia sesión de nuevo.",
    unauthenticated: "Inicia sesión para continuar.",
    unknown_group_persona: "Persona de grupo desconocida.",
    unknown_kid: "El token indica una clave desconocida.",
    unknown_provider: "Proveedor de inicio de sesión desconocido.",
    unsupported_media_type:
      "El cuerpo de la solicitud debe ser JSON (Content-Type: application/json).",
    unsupported_token_typ: "El tipo de token no es compatible.",
    use_dpop_nonce:
      "La solicitud debe reintentarse con el nonce DPoP del servidor.",
    user_banned: "Tu cuenta está deshabilitada.",
    user_banned_until: "Tu cuenta está bloqueada hasta el {time}.",
    user_not_found: "Usuario no encontrado.",
    user_referenced: "El usuario todavía está referenciado.",
    username_cannot_contain_at: "El nombre de usuario no puede contener @.",
    username_cannot_start_with_plus:
      "El nombre de usuario no puede comenzar con +.",
    username_in_use: "Este nombre de usuario ya está en uso.",
    username_invalid_characters:
      "El nombre de usuario solo puede contener letras, números y guiones bajos (_).",
    username_must_start_with_letter:
      "El nombre de usuario debe comenzar con una letra.",
    username_not_allowed: "Este nombre de usuario no está permitido.",
    username_too_long:
      "El nombre de usuario debe tener como máximo 30 caracteres.",
    username_too_short:
      "El nombre de usuario debe tener al menos 4 caracteres.",
    verification_required: "Verifica tus datos de contacto para continuar.",
    verification_unavailable:
      "No pudimos enviar tu código de verificación. Inténtalo de nuevo en unos minutos.",
    wallet_already_linked: "Esa billetera ya está vinculada a otra cuenta.",
    wallet_change_requires_unlink:
      "Desvincula tu billetera actual antes de conectar otra.",
    provider_subject_mismatch:
      "La identidad actual del proveedor difiere de la cuenta esperada. Verifique la cuenta antes de volver a intentarlo.",
    tenant_mismatch: "Esa cuenta o recurso pertenece a otro inquilino.",
    tenant_not_found: "No se encontró el inquilino.",
    tenant_required: "Se debe seleccionar un inquilino.",
  },
}
