export function installAuthUi({ $, api, enter }) {
  $('login-form').addEventListener('submit', async event => {
    event.preventDefault(); $('login-button').disabled = true; $('login-error').textContent = '';
    try { const data = await api('/portal/login', { email: $('email').value.trim(), password: $('password').value, otp: $('login-otp').value }); $('password').value = ''; $('login-otp').value=''; $('login-otp').required=false; $('login-otp-box').hidden=true; await enter(data.user); }
    catch (error) {
      $('login-error').textContent = error.message;
      if(['MFA_REQUIRED','MFA_INVALID','MFA_SETUP_REQUIRED'].includes(error.reason))$('mfa-open').hidden=false;
      if(error.reason==='MFA_SETUP_REQUIRED'){$('login-otp').required=false;$('login-otp-box').hidden=true;}
      if(error.reason==='MFA_REQUIRED'||error.reason==='MFA_INVALID'){$('login-otp-box').hidden=false;$('login-otp').required=true;$('login-otp').value='';$('login-otp').focus();}
    }
    finally { $('login-button').disabled = false; }
  });

  const mfaDialog=$('mfa-dialog');
  let mfaHandle='',mfaGeneration=0,mfaRunning=false;
  function clearMfa(){
    mfaGeneration++;mfaHandle='';mfaRunning=false;
    $('mfa-form').reset();$('mfa-setup').hidden=true;$('mfa-codes').hidden=true;$('mfa-codes').textContent='';
    $('mfa-image').removeAttribute('src');$('mfa-secret').textContent='';$('mfa-status').textContent='';
    $('mfa-start-fields').hidden=false;$('mfa-submit').hidden=false;$('mfa-submit').disabled=false;
    $('mfa-submit').textContent='Empezar configuración';$('mfa-disable').hidden=false;$('mfa-cancel').hidden=true;
  }
  $('mfa-open').onclick=()=>{clearMfa();$('mfa-email').value=$('email').value;mfaDialog.showModal();$('mfa-email').focus();};
  $('mfa-close').onclick=()=>mfaDialog.close();
  mfaDialog.addEventListener('close',clearMfa);
  async function runMfa(operation){
    if(mfaRunning||!$('mfa-form').reportValidity())return;
    if(operation==='disable'&&!window.confirm('Tu cuenta quedará bloqueada hasta que administración emita una nueva invitación. ¿Continuar?'))return;
    mfaRunning=true;$('mfa-submit').disabled=true;
    const generation=mfaGeneration;
    try{
      const payload={email:$('mfa-email').value,password:$('mfa-password').value};
      if(operation==='start')Object.assign(payload,{invitation:$('mfa-invite').value,otp:$('mfa-existing').value,recovery:$('mfa-recovery').value});
      if(operation==='confirm')Object.assign(payload,{handle:mfaHandle,otp:$('mfa-new').value});
      if(operation==='cancel')payload.handle=mfaHandle;
      if(operation==='disable')payload.otp=$('mfa-existing').value;
      const response=await api('/portal/mfa/'+operation,payload);
      if(generation!==mfaGeneration||!mfaDialog.open)return;
      if(operation==='start'){
        mfaHandle=response.handle;$('mfa-secret').textContent=response.secret;
        if(typeof response.qr==='string'&&response.qr.startsWith('data:image/png;base64,'))$('mfa-image').src=response.qr;
        $('mfa-setup').hidden=false;$('mfa-start-fields').hidden=true;$('mfa-disable').hidden=true;
        $('mfa-cancel').hidden=false;$('mfa-submit').textContent='Confirmar segundo factor';
        $('mfa-status').textContent='Añade la cuenta en tu aplicación e ingresa el código nuevo.';
        $('mfa-invite').value=$('mfa-recovery').value=$('mfa-existing').value='';
        $('mfa-new').focus();
      }else if(operation==='confirm'){
        mfaHandle='';$('mfa-password').value='';$('password').value='';$('mfa-new').value='';
        $('mfa-image').removeAttribute('src');$('mfa-secret').textContent='';$('mfa-setup').hidden=true;
        $('mfa-cancel').hidden=true;$('mfa-submit').hidden=true;$('mfa-codes').hidden=false;
        $('mfa-codes').textContent=(response.codes||[]).join('\n');
        $('mfa-status').textContent='Segundo factor activado. Guarda estos códigos en un lugar seguro; no se volverán a mostrar.';
      }else{
        clearMfa();$('mfa-status').textContent=operation==='cancel'?'Configuración cancelada.':'Factor desactivado. Se requiere una nueva invitación.';
      }
    }catch(error){if(generation===mfaGeneration&&mfaDialog.open)$('mfa-status').textContent=error.message;}
    finally{if(generation===mfaGeneration){mfaRunning=false;$('mfa-submit').disabled=false;}}
  }
  $('mfa-form').onsubmit=event=>{event.preventDefault();void runMfa(mfaHandle?'confirm':'start');};
  $('mfa-cancel').onclick=()=>void runMfa('cancel');
  $('mfa-disable').onclick=()=>void runMfa('disable');

  const resetDialog = $('reset-dialog');
  let resetRequest = 0;
  $('reset-password').onclick = () => {
    $('reset-email').value = $('email').value.trim();
    $('reset-email').readOnly = false;
    $('reset-status').textContent = '';
    $('reset-send').disabled = false;
    resetDialog.showModal();
    $('reset-email').focus();
  };
  $('reset-close').onclick = () => resetDialog.close();
  resetDialog.addEventListener('close', () => {
    resetRequest++;
    $('reset-form').reset();
    $('reset-status').textContent = '';
  });
  $('reset-form').onsubmit = async event => {
    event.preventDefault();
    const send = $('reset-send'), input = $('reset-email'), feedback = $('reset-status');
    if (send.disabled) return;
    const request = ++resetRequest;
    const email = input.value.trim();
    input.readOnly = send.disabled = true;
    feedback.textContent = 'Procesando solicitud…';
    try {
      const result = await api('/portal/password-reset', { email });
      if (request !== resetRequest || !resetDialog.open) return;
      feedback.textContent = result.message;
      $('email').value = email;
      $('password').value = '';
      $('login-error').textContent = '';
      $('reset-close').focus();
    } catch (error) {
      if (request !== resetRequest || !resetDialog.open) return;
      feedback.textContent = error.message;
      input.readOnly = send.disabled = false;
      input.focus();
    }
  };
  $('show-password').onchange = () => { $('password').type = $('show-password').checked ? 'text' : 'password'; };
}
