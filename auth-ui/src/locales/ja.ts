import type { AuthUiMessageBundle } from "../i18n/messages.ts"

export const ja: AuthUiMessageBundle = {
  contactProof: {
    titleEmail: "まずメールアドレスを認証してください",
    titlePhone: "まず電話番号を認証してください",
    description:
      "この操作には認証済みの連絡先が必要です。{value} にコードを送信し、その後で操作を完了します。",
  },
  common: {
    continue: "続行",
    cancel: "キャンセル",
    back: "戻る",
    close: "閉じる",
    save: "保存",
    saving: "保存中...",
    verify: "確認",
    verifying: "認証中...",
    sending: "送信中...",
    loading: "読み込み中...",
    sendCode: "コードを送信",
    resendCode: "コードを再送信",
    resendIn: "{seconds}秒後にコードを再送信",
    or: "または",
    showPassword: "パスワードを表示",
    hidePassword: "パスワードを隠す",
    copy: "コピー",
    copied: "コピーしました",
    download: ".txtとしてダウンロード",
    goHome: "ホームページへ",
    verified: "認証済み",
    unverified: "未認証",
    enabled: "有効",
    disabled: "無効",
  },
  fields: {
    emailOrPhone: "メールアドレスまたは電話番号",
    usernameEmailOrPhone: "ユーザー名、メールアドレス、または電話番号",
    email: "メールアドレス",
    emailPlaceholder: "you@example.com",
    phone: "電話番号",
    phonePlaceholder: "電話番号を入力",
    username: "ユーザー名",
    password: "パスワード",
    confirmPassword: "パスワード（確認）",
    newPassword: "新しいパスワード",
    verificationCode: "認証コード",
    generatePassword: "安全なランダムパスワードを生成",
  },
  validation: {
    emailOrPhoneRequired: "メールアドレスまたは電話番号を入力してください",
    usernameEmailOrPhoneRequired:
      "ユーザー名、メールアドレス、または電話番号を入力してください",
    emailInvalid: "有効なメールアドレスを入力してください",
    phoneInvalid: "有効な電話番号を入力してください（例: +1234567890）",
    usernameRequired: "ユーザー名を入力してください",
    usernameTooShort: "ユーザー名は{min}文字以上である必要があります。",
    usernameTooLong: "ユーザー名は{max}文字を超えられません。",
    passwordRequired: "パスワードを入力してください",
    passwordMinLength: "パスワードは{min}文字以上で入力してください",
    confirmPasswordRequired: "パスワードを確認してください",
    passwordsDoNotMatch: "パスワードが一致しません",
  },
  signIn: {
    tabsLabel: "ログインまたはアカウント作成",
    resetRequiredAction: "パスワードをリセット",
    recovered: "アカウントが復元されました。ログインして続行してください。",
    title: "ログイン",
    titleCombined: "ログイン／新規登録",
    description: "続行するにはログインまたはアカウント作成をしてください",
    descriptionSignIn: "続行するにはログインしてください",
    submit: "ログイン",
    forgotPassword: "パスワードをお忘れですか？",
    continueWith: "{provider}で続行",
    withPasskey: "パスキーでサインイン",
    connecting: "接続中...",
    success: "ログインしました",
    mfaReauthentication:
      "お使いのアカウントでは二要素認証が必要になりました。設定を完了するには、もう一度ログインしてください。",
  },
  contactSignIn: {
    title: "ログインまたは登録",
    description:
      "メールアドレスまたは電話番号を入力してください。コードをお送りします。",
    codeTitle: "コードを入力",
    codeSentTo: "{destination} に6桁のコードを送信しました。",
    codeWait:
      "メールを確認してください。{seconds} 秒後に別のコードをリクエストできます。",
    useDifferent: "別のメールアドレスまたは電話番号を使う",
  },
  agreements: {
    signUpTitle: "アカウントを作成",
    signUpDescription: "登録を完了するには、以下を読んで同意してください:",
    dueTitle: "規約をご確認ください",
    dueDescription: "続けるには、以下を読んで同意してください:",
    accept: "内容を読み、同意します",
    agreeTo: "以下を読み、同意します:",
    required: "アカウントを作成するには同意が必要です",
    createAccount: "アカウントを作成",
    continue: "同意して続ける",
    decline: "ログアウト",
  },
  consent: {
    title: "{client} があなたのアカウントへのアクセスを求めています",
    through: "アプリ {client} 経由です。",
    wants: "許可すると次のことができます:",
    scopes: {
      openid: "このネットワークでのあなたを識別する",
      email: "確認済みのメールアドレスを見る",
      phone: "確認済みの電話番号を見る",
      profile: "公開プロフィールを見る",
    },
    returnsTo: "{host} に戻ります。",
    privacy: "プライバシーポリシー",
    terms: "利用規約",
    allow: "許可する",
    deny: "キャンセル",
  },
  passkeyOffer: {
    title: "次回はもっと速くログイン",
    description:
      "パスキーを追加すると、コードなしで指紋、顔、画面ロックでログインできます。",
    add: "パスキーを追加",
    skip: "今はしない",
    window: "このブラウザでは新しいウィンドウでパスキーを追加します。",
    openWindow: "新しいウィンドウで続ける",
  },
  register: {
    passwordHint: "{min}文字以上にしてください。",
    complete: "アカウントの準備ができました。ログインして続行してください。",
    title: "アカウントを作成",
    submit: "新規登録",
    signUpWith: "{provider}で登録",
    legalPrefix: "登録することで、以下に同意したものとみなされます：",
    terms: "利用規約",
    privacy: "プライバシーポリシー",
    and: "と",
  },
  verify: {
    cancelBody:
      "{identifier} の保留中の登録を削除し、最初からやり直せるようにします。",
    title: "アカウントを認証してください",
    titleEmail: "メールアドレスを認証",
    titlePhone: "電話番号を認証",
    pleaseVerify: "続行するにはアカウントを認証してください。",
    codeSentTo: "{destination} に認証コードを送信しました。",
    instructions: "登録を完了するには、以下にコードを入力してください。",
    submitEmail: "メールアドレスを認証",
    submitPhone: "電話番号を認証",
    didntReceive: "コードが届きませんか？",
    resend: "再送信",
    codeSent: "認証コードを送信しました！メッセージをご確認ください。",
    verifying: "認証中...",
    success: "認証しました！",
    successSignedIn: "認証してログインしました！",
    errorTitle: "認証エラー",
    cancelRegistration: "登録をキャンセル",
    keepRegistration: "登録を続ける",
    cancelConfirmTitle: "登録をキャンセルしますか？",
  },
  resetPassword: {
    backToSignIn: "ログインに戻る",
    requestNewLink: "新しいリンクをリクエスト",
    requestTitle: "パスワードをリセット",
    requestDescription:
      "メールアドレスまたは電話番号を入力すると、リセット用のリンクをお送りします。",
    requestEmailDescription:
      "メールアドレスを入力してください。リセット用のリンクをお送りします。",
    emailOnly:
      "メールアドレスを入力してください。ユーザー名と電話番号は使えません。",
    emailOrPhoneOnly:
      "メールアドレスまたは電話番号を入力してください。ユーザー名は使えません。",
    sendLink: "リセットリンクを送信",
    emailSentTitle: "メールを確認してください",
    emailSentDescription:
      "パスワードリセットの手順をメールでお送りしました。リンクから新しいパスワードを設定してください。",
    smsSentTitle: "メッセージを確認してください",
    smsSentDescription:
      "パスワードリセットの手順をSMSでお送りしました。リンクから新しいパスワードを設定してください。",
    title: "パスワードをリセット",
    instructions: "アカウントの新しいパスワードを設定してください。",
    submit: "パスワードをリセット",
    successTitle: "パスワードのリセットが完了しました",
    successDescription:
      "パスワードを更新しました。新しいパスワードでログインできます。",
    errorTitle: "パスワードリセットエラー",
    invalidLink:
      "このパスワードリセットリンクは無効か期限切れです。新しいリンクをリクエストしてください。",
  },
  twoFactor: {
    challengeTitle: "本人確認",
    codePrompt: "{method}に送信された2FAコードを入力してください。",
    codePromptTotp: "認証アプリの6桁のコードを入力してください。",
    backupPrompt: "続行するにはバックアップコードを1つ入力してください。",
    backupPlaceholder: "バックアップコードを入力",
    useBackup: "バックアップコードを使用",
    useCode: "認証コードを使用",
    enrollmentRequired: "ログインを完了するには二要素認証の設定が必要です。",
    methods: {
      email: "メール",
      sms: "SMS",
      totp: "認証アプリ",
    },
    hints: {
      email: "メールアドレスにコードを送信します。",
      sms: "電話番号にSMSでコードを送信します。",
      totp: "Google Authenticatorなどのアプリでコードを生成します。",
    },
    scanQr:
      "認証アプリを開いて、このコードをスキャンしてください。Microsoft Authenticator では「+」→「その他のアカウント」を選びます。",
    openInAuthenticator: "認証アプリで開く",
    deviceSetupHint:
      "開くアプリはデバイスによって選ばれます。特定の認証アプリを使う場合は、そのアプリを開いてQRコードをスキャンしてください。",
    showSetupKey: "手動セットアップキーを表示",
    hideSetupKey: "手動セットアップキーを隠す",
    enterSecretManually: "またはキーを手動で入力",
    backupCodes: "バックアップコード",
    backupCodesDescription:
      "これらのコードは安全な場所に保管してください。認証方法が使えなくなった場合、各コードは1回だけ使用できます。",
  },
  stepUp: {
    title: "本人確認",
    description: "このアカウント変更を保存する前に、もう一度認証してください。",
    withProvider: "{provider}を使用",
    withPasskey: "パスキーを使用",
    withWallet: "ウォレットを使用",
    confirming: "確認中...",
    failed: "再認証に失敗しました。",
    noMethods: "このアカウントで利用できる再認証方法はありません。",
    chooseMethod: "確認方法",
    methodPassword: "パスワード",
    totpPrompt: "認証アプリに表示される6桁のコードを入力してください。",
    sendPrompt: "{method}にワンタイムコードを送信します。",
    codeSentTo: "{destination} に送信したコードを入力してください。",
    sendTo: "{destination} にワンタイムコードを送信します。",
    yourPhone: "お使いの電話番号",
    backupPrompt: "未使用のバックアップコードを1つ入力してください。",
    useBackup: "バックアップコードを使う",
    useCode: "確認コードを使う",
    providerPrompt: "{provider} に移動し、完了後にこのページへ戻ります。",
    submit: "確認",
  },
  account: {
    logout: "ログアウト",
    contact: {
      change: "変更",
      add: "追加",
      verify: "確認",
      codeSentTo: "{value} に送信したコードを入力してください。",
      codeBurned:
        "このコードは再利用できません。新しいコードを送信して続行してください。",
      sendNewCode: "新しいコードを送信",
      phoneHint: "国番号を含めて入力してください（例: +81 90 1234 5678）。",
      noneSet: "未設定",
    },
    email: {
      title: "メールアドレス",
      changeDescription:
        "新しいメールアドレスを入力してください。確認用のコードをお送りします。",
      newEmail: "新しいメールアドレス",
      confirmChange: "変更を確定",
      changed: "メールアドレスを変更しました！",
      unchanged: "新しいメールアドレスが現在のアドレスと同じです",
    },
    phone: {
      title: "電話番号",
      remove: "削除",
      removeTitle: "電話番号を削除しますか？",
      removeDescription:
        "{value} ではサインイン、コードの受信、このアカウントの復旧ができなくなります。",
      verify: "電話番号を認証",
      verified: "電話番号を認証しました！",
      unchanged: "新しい電話番号が現在の番号と同じです。",
    },
    password: {
      none: "なし",
      title: "パスワード",
      changeTitle: "パスワードを変更",
      setTitle: "パスワードを設定",
      changeDescription:
        "アカウントのパスワードを変更します。新しいパスワードは現在のパスワードと異なる必要があります。",
      setDescription:
        "パスワードを設定すると、メールアドレスとパスワードでもログインできます。",
      submit: "パスワードを更新",
      changed: "パスワードを更新しました！",
      set: "パスワードを設定しました！",
    },
    providers: {
      title: "連携ログインオプション",
      add: "ソーシャルログインを連携",
      available: "アカウントに連携するログイン方法を選択してください。",
      allLinked: "利用可能なソーシャルログインはすべて連携済みです。",
      noneLinked: "連携済みのソーシャルログインはまだありません。",
      linkWith: "{provider}と連携",
      linked: "連携済み",
      notLinked: "未連携",
      linking: "連携中...",
      unlink: "連携解除",
      unlinking: "解除中...",
      unlinkConfirmTitle: "{provider} の連携を解除しますか？",
      unlinkConfirmDescription:
        "再度連携するまで {provider} でログインできなくなります。",
      lastMethodHint:
        "連携を解除する前に、パスワードを設定するか別のログイン方法を連携してください。",
    },
    wallet: {
      title: "Solanaウォレット",
      notLinked: "ウォレットは連携されていません",
      linked: "連携済み：{address}",
      verificationRequired:
        "インポート済み: {address}。このウォレットを使用するには所有権を確認してください。",
      link: "ウォレットを連携",
      linking: "連携中...",
      verify: "ウォレットを確認",
      verifying: "確認中...",
      unlink: "ウォレット連携を解除",
      unlinking: "解除中...",
      unlinkConfirm: "このウォレットとアカウントの連携を解除しますか？",
      notConnected: "まずウォレットを接続してください。",
      unsupported: "このウォレットはメッセージに署名できません。",
    },
    twoFactor: {
      title: "二要素認証",
      description:
        "ログイン時に2つ目の確認を求め、パスワードが盗まれても不正にログインされないようにします。",
      on: "オン",
      off: "オフ",
      requiredByPolicy:
        "アカウントのポリシーにより二要素認証が必要です。確認方法を1つ以上残してください。",
      default: "デフォルト",
      makeDefault: "デフォルトにする",
      remove: "削除",
      removeTitle: "{method}を削除しますか？",
      removeDescription: "この方法でログインを確認できなくなります。",
      add: "方法を追加",
      enable: "有効にする",
      chooseMethod: "確認方法を選択",
      confirmTotp:
        "アプリに表示される6桁のコードを入力して設定を完了してください。",
      codeSentTo: "{destination} に送信したコードを入力してください。",
      yourEmail: "メールアドレス",
      activate: "有効にする",
      disable: "オフにする",
      disableTitle: "二要素認証をオフにしますか？",
      disableDescription:
        "すべての確認方法とバックアップコードが削除され、アカウントはパスワードのみで保護されます。",
      backupTitle: "バックアップコード",
      backupRemaining: "未使用のコード: 残り{count}個",
      regenerate: "新しいコードを生成",
      regenerateTitle: "新しいバックアップコードを生成しますか？",
      regenerateDescription:
        "現在のバックアップコードはすぐに使えなくなります。",
    },
    connectedApps: {
      title: "接続済みのアプリ",
      description: "このアカウントでログインしているサイトとアプリ。",
      since: "{date} に接続",
      disconnect: "接続を解除",
      confirmTitle: "{app} の接続を解除しますか?",
      confirmDescription:
        "{app} はあなたのアカウントにアクセスできなくなり、ログアウトされます。そこでの購入はそのままです。",
    },
    sessions: {
      title: "アクティブなセッション",
      description: "現在アカウントにログインしているデバイスです。",
      current: "このデバイス",
      lastActive: "最終アクティブ {time}",
      revoke: "ログアウト",
      revokeAll: "他のすべてのセッションからログアウト",
      revokeSelected: "選択したセッションからログアウト（{count}）",
      selectSession: "{device} を選択",
      unknownDevice: "不明なデバイス",
      device: "{os} の {browser}",
      signedIn: "ログイン: {time}",
      noOthers: "他の端末ではログインしていません。",
    },
    signInKeys: {
      title: "パスキーとデバイスキー",
      description:
        "端末のパスキーまたはFIDO2セキュリティキーを使えます。PINまたは生体認証で本人確認します。",
      addPasskey: "パスキーを追加",
      none: "パスキーやデバイスキーはまだありません。",
      passkey: "パスキー",
      deviceKey: "デバイスキー",
      current: "このデバイス",
      added: "追加: {time}",
      lastUsed: "最終使用: {time}",
      rename: "名前を変更",
      label: "名前",
      remove: "削除",
      removeTitle: "{name} を削除しますか？",
      removeDescription: "このキーではサインインできなくなります。",
    },
    delete: {
      title: "アカウントを削除",
      dangerZone: "危険な操作",
      description:
        "30日以内にログインすればアカウントを復元できます。その後は完全に削除されます。",
      warningAccess:
        "アカウントを削除すると、アカウントおよび購入したすべてのサブスクリプションにアクセスできなくなります。",
      warningPermanent: "30日を過ぎると、アカウントは復元できません。",
      confirmHint: "確認のため、下の欄に {word} と入力してください。",
      confirmLabel: "確認",
      confirmWord: "DELETE",
      submit: "アカウントを削除",
      success: "アカウントが削除されました。",
    },
  },
  challenge: {
    codeSentTo: "{destination} にコードを送信しました。",
    codeResent: "新しいコードを送信しました。",
    codeBurned:
      "このコードは期限切れか、再利用できません。新しいコードを送信して続行してください。",
    sendNewCode: "新しいコードを送信",
    useFactor: "代わりに{method}を使用",
  },
  newDevice: {
    title: "新しいデバイス",
    description:
      "このデバイスでのサインインを完了するには、{destination} に送信したコードを入力してください。",
  },
  enrollment: {
    startPasskey: "パスキーまたはセキュリティキーを設定",
    passkeyHint:
      "端末やセキュリティキーのPINまたは生体認証で確認します。追加のログインコードは不要です。",
    title: "2段階認証を設定",
    chooseMethod: "ログインコードの受け取り方法を選択してください。",
    startTotp: "認証アプリを設定",
    totpPrompt: "次に、アプリの6桁のコードを入力して完了します。",
    codeSentPrompt: "送信したコードを入力して設定を完了してください。",
    noMethod:
      "このアカウントで利用できる2段階認証の方法がありません。サポートにお問い合わせください。",
    secretLabel: "セットアップキー",
  },
  backupCodes: {
    title: "バックアップコードを保存",
    signedIn:
      "ログインしました。これらのコードを安全な場所に保管してください。認証方法を使えなくなった場合、各コードは1回ずつ使用できます。",
    acknowledge: "バックアップコードを保存しました",
    fileHeader: "バックアップコード。各コードは1回のみ使用できます。",
  },
  recovery: {
    title: "アカウントを復元しますか？",
    description:
      "このアカウントは削除されましたが、まだ復元できます。{when}（{date}）に完全に削除されます。",
    confirm: "アカウントを復元",
  },
  setup: {
    title: "オーナーアカウントを設定",
    description:
      "このサーバーにはまだ管理者がいません。ここで作成するアカウントがオーナーとなり、他のメンバーを招待できます。",
    missingLink:
      "サーバーのログにあるセットアップリンクを開いてください。リンクは24時間、1回だけ使えます。サーバーの運用者は新しいリンクを発行できます。",
    submit: "オーナーアカウントを作成",
    mfaNote: "次に、2段階目のログイン手順でアカウントを保護します。",
  },
  invitation: {
    title: "招待されています",
    signUpDescription:
      "アカウントを作成して招待を受け入れるか、すでにお持ちの場合はログインしてください。",
    signInDescription:
      "ログインするかアカウントを作成してから、招待を受け入れてください。",
    contactDescription:
      "ログインまたはアカウント作成のため、メールアドレスまたは電話番号を入力してください。コードをお送りします。",
    useCode: "メールまたは電話番号のコードで続行",
    usePassword: "代わりにパスワードを使う",
    acceptDescription: "受け入れると、招待されたロールで参加します。",
    accept: "招待を受け入れる",
    accepted: "招待を受け入れました",
    joinedAs: "{role} として参加しました。",
    unproven:
      "{address} はまだ確認されていません。このサーバーは確認コードを送信できませんでした。後でアカウントから確認できます。",
    missingLink:
      "この招待リンクは不完全です。メールからもう一度開くか、新しいリンクを依頼してください。",
  },
  callback: {
    completing: "ログインを完了しています…",
    errorTitle: "ログインに失敗しました",
  },
  oauth: {
    framedTitle: "新しいウィンドウで{client}に進む",
    framed:
      "安全のため、ログインとアクセスの許可は他のサイトの中ではなく、専用のウィンドウで行います。",
    openWindow: "新しいウィンドウで続ける",
    signInTo: "{client} に進むにはログインしてください",
    continuing: "{client} に移動しています…",
  },
  solana: {
    provider: "Solana",
    errors: {
      not_connected: "続行するにはウォレットを接続してください。",
      unsupported: "このウォレットはメッセージに署名できません。",
      rejected: "署名リクエストが拒否されました。",
      invalid_signature: "ウォレットが無効な署名を返しました。",
      busy: "ウォレットが使用中です。もう一度お試しください。",
    },
  },
  errors: {
    agreement_required: "続けるには規約に同意してください。",
    deletion_refused: "このアカウントはまだ削除できません。",
    consent_revocation_refused: "このアプリはまだ連携を解除できません。",
    phone_country_not_allowed: "この国の番号にはSMSを送信できません。",
    phone_number_not_allowed:
      "この番号にはSMSを送信できません。携帯電話番号かメールアドレスを使用してください。",
    captcha_failed:
      "ロボットでないことの確認を完了してから、もう一度お試しください。",
    captcha_unavailable:
      "ロボットでないことの確認は現在利用できません。しばらくしてからもう一度お試しください。",
    authorization_request_not_found:
      "このログインリクエストは期限切れです。アプリに戻ってもう一度お試しください。",
    network_error:
      "サーバーに接続できませんでした。接続を確認して、もう一度お試しください。",
    server_unavailable:
      "サーバーが現在応答していません。しばらくしてからもう一度お試しください。",
    popup_blocked:
      "ログインウィンドウがブロックされました。ポップアップを許可してもう一度お試しください。",
    popup_closed: "ログインウィンドウが閉じられました。",
    popup_timeout:
      "ログインウィンドウがタイムアウトしました。もう一度お試しください。",
    session_changed:
      "別のタブでセッションが変更されました。もう一度お試しください。",
    generic: "問題が発生しました。もう一度お試しください。",
    "2fa_enrollment_required":
      "ログインを完了するには二要素認証の設定が必要です。",
    "2fa_factor_exists":
      "二要素認証の方法はすでに登録されています。追加する前に削除してください。",
    "2fa_method_unavailable": "その二要素認証の方法は利用できません。",
    "2fa_required": "二要素認証が必要です。",
    "2fa_required_by_policy":
      "アカウントのポリシーにより二要素認証が必要です。第2要素を1つ以上登録したままにしてください。",
    access_denied: "ログインがキャンセルされました。",
    account_authority_escalation:
      "そのアカウントに対する上位の権限がありません。",
    account_disabled: "このアカウントは無効になっています。",
    account_exists_link_required:
      "このメールアドレスのアカウントはすでに存在します。ログインしてから、アカウントページでプロバイダーを連携してください。",
    account_recovery_expired: "アカウント復旧の期間が終了しました。",
    account_recovery_required:
      "ログインする前にアカウントの復旧を確認してください。",
    address_mismatch: "アドレスが一致しません。",
    address_required: "アドレスが必要です。",
    api_key_expired: "APIキーの有効期限が切れています。",
    api_key_invalid: "APIキーが無効です。",
    api_key_not_found: "APIキーが見つかりません。",
    api_key_revoked: "APIキーは取り消されています。",
    auth_required_for_link: "プロバイダーを連携する前にログインしてください。",
    authentication_failed: "認証に失敗しました。",
    bad_audience: "トークンのオーディエンスが受け入れられません。",
    bad_issuer: "トークンの発行者は信頼されていません。",
    bootstrap_database_not_empty:
      "データベースが空ではないため、ブートストラップを拒否しました。",
    cannot_remove_last_contact:
      "電話番号を削除する前に、メールアドレスを確認してください。",
    cannot_target_self: "この操作を自分自身に対して行うことはできません。",
    cannot_unlink_last_login_method: "最後のログイン方法は連携解除できません。",
    challenge_expired:
      "認証セッションの有効期限が切れました。最初からやり直してください。",
    challenge_mismatch: "認証に失敗しました。",
    challenge_not_found:
      "認証セッションの有効期限が切れました。最初からやり直してください。",
    code_expired:
      "このコードは期限切れか、再利用できません。新しいコードを送信してください。",
    confirmation_wrong_token_type:
      "このトークンタイプは確認クレームを受け付けません。",
    consent_required: "続行するにはこのアプリを許可してください。",
    contact_not_verified: "メールアドレスまたは電話番号が認証されていません。",
    device_keys_disabled: "デバイスキーは無効になっています。",
    email_already_verified: "メールアドレスはすでに認証されています。",
    email_delivery_failed:
      "認証メールを配信できませんでした。もう一度お試しいただくか、サポートにお問い合わせください。",
    email_in_use: "このメールアドレスはすでに使用されています。",
    email_unavailable: "現在メールはご利用いただけません。",
    entitlement_filter_unavailable:
      "利用権によるフィルタリングは利用できません。",
    event_cursor_expired:
      "このイベントカーソルは保持されていません。現在の状態から再同期してください。",
    event_kind_removed:
      "kind フィルターは削除されました。イベントの種類ごとに type で絞り込んでください。",
    external_invites_disabled: "招待リンクは無効になっています。",
    forbidden: "この操作を行う権限がありません。",
    group_conflict:
      "このグループIDは、削除済みのグループまたは別のペルソナのグループで使用されています。",
    group_not_found: "グループが見つかりません。",
    insufficient_authority: "この操作を行う権限がありません。",
    internal_error: "サーバー側で問題が発生しました。もう一度お試しください。",
    invalid_2fa_method: "二要素認証の方法が無効です。",
    invalid_address: "アドレスが無効です。",
    invalid_bootstrap_manifest: "ブートストラップマニフェストが無効です。",
    invalid_challenge: "二要素認証のセッションが無効か期限切れです。",
    invalid_code: "認証コードが無効です。",
    invalid_confirmation: "確認クレームが無効です。",
    invalid_credentials: "メールアドレスまたはパスワードが正しくありません。",
    invalid_domain: "認証に失敗しました。",
    invalid_email: "有効なメールアドレスを入力してください。",
    invalid_expiry: "有効期限が無効です。",
    invalid_id_token: "IDトークンが無効か期限切れです。",
    invalid_identifier:
      "有効なメールアドレスまたは電話番号を入力してください。",
    invalid_invite: "招待が無効です。",
    invalid_link: "このリンクは無効か期限切れです。",
    invalid_message_encoding: "メッセージのエンコードが無効です。",
    invalid_oauth_client: "OAuthクライアントのメタデータが無効です。",
    invalid_password: "パスワードが正しくありません。もう一度お試しください。",
    invalid_phone_number: "有効な電話番号を入力してください。",
    invalid_preferred_language: "優先言語が無効です。",
    invalid_provider: "そのログインプロバイダーには対応していません。",
    invalid_remote_application: "リモートアプリケーションが無効です。",
    invalid_request:
      "無効なリクエストです。入力内容を確認して、もう一度お試しください。",
    invalid_signature: "ウォレットの署名が無効です。",
    invalid_signature_encoding: "署名のエンコードが無効です。",
    invalid_state: "ログインセッションが無効です。もう一度お試しください。",
    invalid_tenant_slug:
      "テナント名には英小文字、数字、ハイフンを使用し、先頭と末尾は英字または数字にして、63文字以内にしてください。",
    invalid_timestamp:
      "認証セッションの有効期限が切れました。最初からやり直してください。",
    invalid_token: "認証トークンが無効です。",
    invalid_ui: "ui パラメーターが無効です。",
    invalid_until: "until の値が無効です。",
    invitation_expired: "招待の有効期限が切れています。",
    invitation_not_found: "招待が見つかりません。",
    invitation_revoked: "招待は取り消されました。",
    invitations_disabled: "招待は無効になっています。",
    issuer_keys_unavailable: "トークン発行者の署名鍵は一時的に利用できません。",
    last_owner: "最後のオーナーは削除できません。",
    method_not_allowed: "このパスではそのメソッドは許可されていません。",
    missing_audience: "トークンにオーディエンスが含まれていません。",
    missing_client_id: "トークンにクライアントが指定されていません。",
    missing_exp: "トークンに有効期限が含まれていません。",
    missing_fields: "必須項目をすべて入力してください。",
    missing_kid: "トークンに鍵が指定されていません。",
    missing_name: "名前が必要です。",
    missing_session_id: "セッションIDが必要です。",
    missing_sid_claim: "トークンにセッションが含まれていません。",
    missing_sub: "トークンにサブジェクトが含まれていません。",
    missing_token_typ: "トークンにタイプが含まれていません。",
    name_admission_refused: "その名前は拒否されました。",
    no_session: "ログイン中のセッションがありません。",
    not_found: "要求されたリソースが見つかりません。",
    not_implemented: "実装されていません。",
    oauth_client_limit_reached:
      "このグループが登録できるOAuthクライアントの上限に達しました。",
    oauth_client_not_found: "OAuthクライアントが見つかりません。",
    oauth_consent_not_found: "そのアプリは接続されていません。",
    oauth_grant_refused: "認可が拒否されました。",
    oidc_begin_failed: "プロバイダーでのログインを開始できませんでした。",
    oidc_exchange_failed: "プロバイダーでのログインを完了できませんでした。",
    origin_not_allowed: "リクエストのオリジンは許可されていません。",
    passkey_clone_detected: "パスキーが複製された可能性があります。",
    passkey_not_found: "パスキーが見つかりません。",
    passkey_required:
      "このアカウントはパスキーでサインインします。続行するにはパスキーを使用してください。",
    passkey_user_verification_required:
      "パスキーでユーザー認証を行う必要があります。",
    captcha_required:
      "ロボットでないことを確認してから、もう一度お試しください。",
    password_compromised:
      "このパスワードは既知のデータ漏洩に含まれています。別のパスワードを選択してください。",
    password_contains_identifier:
      "パスワードにユーザー名やメールアドレスを含めることはできません。",
    password_reset_email_sent:
      "セキュリティのため、新しいパスワードを設定してください。メールを送信しました。",
    password_reset_required:
      "サインインする前にパスワードのリセットが必要です。",
    password_reset_support_required:
      "セキュリティのためサインイン前にパスワードをリセットする必要がありますが、このアカウントにはメールアドレスが登録されていません。サポートにお問い合わせください。",
    password_reused:
      "現在のパスワードとは異なる新しいパスワードを選択してください。",
    password_too_common:
      "このパスワードは一般的すぎます。推測されにくいものを選んでください。",
    password_too_long: "パスワードが長すぎます。",
    password_too_short: "パスワードは8文字以上で入力してください。",
    passwordless_disabled: "パスワードなしのログインは無効になっています。",
    phone_already_verified: "電話番号はすでに認証されています。",
    phone_in_use: "この電話番号はすでに使用されています。",
    phone_number_must_be_e164:
      "電話番号を国際形式で入力してください（例: +1234567890）。",
    phone_number_required: "電話番号が必要です。",
    provider_already_linked:
      "このプロバイダーアカウントは別のユーザーに連携されています。",
    provider_change_requires_unlink:
      "別のアカウントを連携する前に、現在のアカウントの連携を解除してください。",
    provider_error:
      "プロバイダーでエラーが発生しました。もう一度お試しください。",
    provider_not_linked: "そのプロバイダーは連携されていません。",
    provider_unavailable:
      "サインインプロバイダーは一時的に利用できません。しばらくしてからもう一度お試しください。",
    rate_limited:
      "試行回数が多すぎます。しばらくしてからもう一度お試しください。",
    rate_limited_in: "試行回数が多すぎます。{time}後にもう一度お試しください。",
    remote_application_issuer_conflict:
      "その発行者はすでに別のリモートアプリケーションに属しています。",
    remote_application_not_found: "リモートアプリケーションが見つかりません。",
    reserved_issuer: "その発行者は予約されています。",
    role_assignment_escalation:
      "そのロールにはあなたが持っていない権限が含まれています。",
    role_exists: "このグループにはすでに同じ名前のロールがあります。",
    role_limit_reached: "このグループで定義できるロールの上限に達しました。",
    role_not_assignable: "このグループではそのロールを割り当てられません。",
    role_not_editable: "変更できるのはグループで定義したロールのみです。",
    role_not_found: "ロールが見つかりません。",
    sender_proof_required: "このトークンには送信者の証明が必要です。",
    server_busy:
      "サーバーが混み合っています。しばらくしてからもう一度お試しください。",
    tenant_conflict: "このIDのテナントには、すでに別の名前が付いています。",
    tenant_name_taken: "そのテナント名はすでに使用されています。",
    token_not_yet_valid: "トークンはまだ有効ではありません。",
    too_many_accounts:
      "本日このデバイスからサインインしたアカウントが多すぎます。しばらくしてからもう一度お試しください。",
    too_many_devices:
      "本日このアカウントに新しいデバイスからのサインインが多すぎます。しばらくしてから、または以前に使用したデバイスでお試しください。",
    registration_disabled: "現在、新規登録は停止しています。",
    rename_rate_limited:
      "ユーザー名の変更回数が多すぎます。しばらくしてからもう一度お試しください。",
    renames_disabled: "ユーザー名の変更は無効になっています。",
    session_revoked: "セッションが終了しました。もう一度ログインしてください。",
    setup_link_invalid:
      "このセットアップリンクは無効、使用済み、または期限切れです。サーバーの運用者に新しいリンクを依頼してください。",
    single_tenant:
      "このデプロイのテナントは1つです。追加するにはマルチテナントモードが必要です。",
    sms_delivery_failed:
      "認証SMSを配信できませんでした。メールをお試しいただくか、サポートにお問い合わせください。",
    sms_unavailable: "現在SMSはご利用いただけません。メールをご利用ください。",
    step_up_required: "続行するには本人確認を行ってください。",
    token_expired:
      "セッションの有効期限が切れました。もう一度ログインしてください。",
    unauthenticated: "続行するにはログインしてください。",
    unknown_group_persona: "不明なグループペルソナです。",
    unknown_kid: "トークンに不明な鍵が指定されています。",
    unknown_provider: "不明なログインプロバイダーです。",
    unsupported_media_type:
      "リクエスト本文はJSON（Content-Type: application/json）である必要があります。",
    unsupported_token_typ: "このトークンタイプはサポートされていません。",
    use_dpop_nonce:
      "サーバーのDPoP nonceを使ってリクエストを再試行する必要があります。",
    user_banned: "お使いのアカウントは無効になっています。",
    user_banned_until: "お使いのアカウントは{time}まで利用を停止されています。",
    user_not_found: "ユーザーが見つかりません。",
    user_referenced: "このユーザーはまだ参照されています。",
    username_cannot_contain_at: "ユーザー名に @ は使用できません。",
    username_cannot_start_with_plus:
      "ユーザー名を + で始めることはできません。",
    username_in_use: "このユーザー名はすでに使用されています。",
    username_invalid_characters:
      "ユーザー名には英数字とアンダースコア（_）のみ使用できます。",
    username_must_start_with_letter: "ユーザー名は英字で始める必要があります。",
    username_not_allowed: "このユーザー名は使用できません。",
    username_too_long: "ユーザー名は30文字以内で入力してください。",
    username_too_short: "ユーザー名は4文字以上で入力してください。",
    verification_required: "続行するには連絡先情報を認証してください。",
    verification_unavailable:
      "認証コードを送信できませんでした。しばらくしてからもう一度お試しください。",
    wallet_already_linked:
      "そのウォレットはすでに別のアカウントに連携されています。",
    wallet_change_requires_unlink:
      "別のウォレットを接続する前に、現在のウォレットの連携を解除してください。",
    provider_subject_mismatch:
      "現在のプロバイダーのアカウントが想定されたものと一致しません。アカウントを確認してからもう一度お試しください。",
    tenant_mismatch:
      "そのアカウントまたはリソースは別のテナントに属しています。",
    tenant_not_found: "テナントが見つかりませんでした。",
    tenant_required: "テナントを選択する必要があります。",
  },
}
