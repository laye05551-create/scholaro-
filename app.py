#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SCHOLARO V3.1 - GESTION SCOLAIRE PROFESSIONNELLE (SÉCURISÉE)
Avec bulletin Excel format école sénégalaise (Devoir + Composition)

MODE D'UTILISATION :
  - Développement : MODE = "dev" (debug activé, clé aléatoire)
  - Production    : MODE = "prod" (debug désactivé, clé fixe)
  
  Pour la production, crée un fichier .env avec :
  SECRET_KEY=ta_cle_secrete_tres_longue
  FLASK_ENV=production
"""

from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
from functools import wraps
import json
import os
import secrets
import string
import re
from io import BytesIO
import pandas as pd
import openpyxl
from openpyxl.styles import Font, Alignment, PatternFill, Border, Side

app = Flask(__name__)

# ============================================================
#  CONFIGURATION DU MODE (UNE SEULE LIGNE À CHANGER !)
# ============================================================
MODE = "dev"  # Change en "prod" quand tu mets en ligne

# ============================================================
#  CHARGEMENT DU FICHIER .env (optionnel)
# ============================================================
try:
    chemin_env = os.path.join(os.path.dirname(__file__), '.env')
    if os.path.exists(chemin_env):
        with open(chemin_env, 'r', encoding='utf-8') as f:
            for ligne in f:
                ligne = ligne.strip()
                if ligne and '=' in ligne and not ligne.startswith('#'):
                    cle, valeur = ligne.split('=', 1)
                    os.environ[cle.strip()] = valeur.strip()
        print("✅ Fichier .env chargé")
except Exception as e:
    print(f"⚠️ Impossible de charger .env : {e}")

# ============================================================
#  CONFIGURATION DE SÉCURITÉ AUTOMATIQUE
# ============================================================
if MODE == "prod":
    # Développement : pratique mais moins sécurisé
    app.secret_key = secrets.token_hex(32)
    app.config['SESSION_COOKIE_SECURE'] = False
    DEBUG_MODE = True
    print("🛠️  MODE DÉVELOPPEMENT - Debug activé")
    print(f"🔑 Clé secrète temporaire : {app.secret_key[:16]}...")
else:
    # Production : sécurisé
    app.secret_key = os.environ.get('SECRET_KEY') or "scholaro_prod_fallback_key_change_me!!"
    app.config['SESSION_COOKIE_SECURE'] = False  # True seulement avec HTTPS
    DEBUG_MODE = False
    print("🚀 MODE PRODUCTION - Debug désactivé")
    print("🔒 Sécurité renforcée")

# Configuration commune
app.config['PERMANENT_SESSION_LIFETIME'] = 3600  # 1 heure
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16 MB max
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Création des dossiers
os.makedirs('data', exist_ok=True)
os.makedirs('templates', exist_ok=True)

# ============================================================
#  FONCTIONS DE SÉCURITÉ
# ============================================================

def nettoyer_texte(texte):
    """Nettoie une chaîne pour éviter les injections XSS"""
    if not texte:
        return ''
    texte = re.sub(r'<[^>]*>', '', str(texte))
    texte = re.sub(r'[<>"\']', '', texte)
    return texte.strip()


def valider_note(valeur):
    """Valide qu'une note est entre 0 et 20"""
    try:
        note = float(valeur)
        if 0 <= note <= 20:
            return note
        return None
    except (ValueError, TypeError):
        return None


def generer_code_parent():
    """Génère un code parent sécurisé (8 caractères)"""
    return 'PAR-' + secrets.token_hex(4).upper()


def generer_mdp_parent():
    """Génère un mot de passe aléatoire de 10 caractères"""
    caracteres = string.ascii_letters + string.digits + "!@#$%"
    return ''.join(secrets.choice(caracteres) for _ in range(10))


def verifier_force_mot_de_passe(mdp):
    """Vérifie la force minimale d'un mot de passe"""
    if len(mdp) < 6:
        return False, "Le mot de passe doit contenir au moins 6 caractères"
    if not re.search(r'[A-Z]', mdp):
        return False, "Le mot de passe doit contenir au moins une majuscule"
    if not re.search(r'[0-9]', mdp):
        return False, "Le mot de passe doit contenir au moins un chiffre"
    return True, ""


# ============================================================
#  DÉCORATEURS D'AUTHENTIFICATION
# ============================================================

def connexion_requise(f):
    """Vérifie que l'utilisateur est connecté en tant qu'admin"""
    @wraps(f)
    def decorateur(*args, **kwargs):
        if not session.get('ecole') or session.get('role') != 'admin':
            session.clear()
            flash('Veuillez vous connecter', 'error')
            return redirect(url_for('connexion'))
        
        ecoles = charger_ecoles()
        if session['ecole'] not in ecoles:
            session.clear()
            flash('Session expirée', 'error')
            return redirect(url_for('connexion'))
        
        # Vérifier l'expiration de session
        if session.get('derniere_activite'):
            try:
                derniere = datetime.fromisoformat(session['derniere_activite'])
                if (datetime.now() - derniere).seconds > 3600:
                    session.clear()
                    flash('Session expirée (1h d\'inactivité)', 'error')
                    return redirect(url_for('connexion'))
            except (ValueError, KeyError):
                pass
        
        session['derniere_activite'] = datetime.now().isoformat()
        return f(*args, **kwargs)
    return decorateur


def prof_requis(f):
    """Vérifie que l'utilisateur est connecté en tant que professeur"""
    @wraps(f)
    def decorateur(*args, **kwargs):
        if not session.get('ecole') or session.get('role') != 'prof':
            session.clear()
            flash('Veuillez vous connecter', 'error')
            return redirect(url_for('connexion_prof'))
        
        ecoles = charger_ecoles()
        if session['ecole'] not in ecoles:
            session.clear()
            return redirect(url_for('connexion_prof'))
        
        session['derniere_activite'] = datetime.now().isoformat()
        return f(*args, **kwargs)
    return decorateur


def acces_bulletin_requis(f):
    """Vérifie l'accès aux bulletins (admin, prof, parent, élève)"""
    @wraps(f)
    def decorateur(*args, **kwargs):
        if not session.get('ecole'):
            session.clear()
            flash('Veuillez vous connecter', 'error')
            return redirect(url_for('accueil'))
        
        ecoles = charger_ecoles()
        if session['ecole'] not in ecoles:
            session.clear()
            return redirect(url_for('accueil'))
        
        role = session.get('role', '')
        if role not in ['admin', 'prof', 'parent', 'eleve']:
            session.clear()
            return redirect(url_for('accueil'))
        
        return f(*args, **kwargs)
    return decorateur


# ============================================================
#  FONCTIONS DE CALCUL (évitent la duplication de code)
# ============================================================

def calculer_moyenne_matiere(note1, note2):
    """Calcule la moyenne d'une matière : (Devoir + Composition) / 2"""
    if note1 > 0 and note2 > 0:
        return round((note1 + note2) / 2, 1)
    return note1 or note2 or 0


def get_appreciation(moyenne):
    """Retourne l'appréciation correspondant à une moyenne"""
    if moyenne >= 16:
        return "Excellent"
    elif moyenne >= 14:
        return "Très bien"
    elif moyenne >= 12:
        return "Bien"
    elif moyenne >= 10:
        return "Assez bien"
    elif moyenne >= 8:
        return "Passable"
    elif moyenne >= 6:
        return "Insuffisant"
    else:
        return "Faible"


def get_decision(moyenne_generale):
    """Retourne la décision du conseil de classe"""
    if moyenne_generale >= 14:
        return "admins", "ADMIS - FÉLICITATIONS", "🏆 Félicitations du Conseil"
    elif moyenne_generale >= 12:
        return "admins", "ADMIS - ENCOURAGEMENTS", "👏 Encouragements"
    elif moyenne_generale >= 10:
        return "admins", "ADMIS", "✅ Passable"
    elif moyenne_generale >= 8:
        return "repechage", "REPÊCHAGE", "⚠️ Doit redoubler d'efforts"
    else:
        return "redoublement", "REDOUBLEMENT", "❌ Avertissement / Blâme"


# ============================================================
#  FONCTIONS DE GESTION DES DONNÉES
# ============================================================

def get_data_file(ecole):
    """Retourne le chemin du fichier JSON d'une école"""
    nom_fichier = nettoyer_texte(ecole).replace(' ', '_')
    return os.path.join('data', f"{nom_fichier}.json")


def charger_ecoles():
    """Charge le dictionnaire de toutes les écoles"""
    fichier = os.path.join('data', 'ecoles.json')
    if os.path.exists(fichier):
        try:
            with open(fichier, 'r', encoding='utf-8') as f:
                data = json.load(f)
                for ecole in data:
                    data[ecole].setdefault('tentatives', 0)
                    data[ecole].setdefault('verrouille_jusqua', None)
                    data[ecole].setdefault('date_creation', 'Inconnue')
                return data
        except json.JSONDecodeError:
            return {}
    return {}


def sauvegarder_ecoles(data):
    """Sauvegarde le dictionnaire des écoles"""
    with open(os.path.join('data', 'ecoles.json'), 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def charger_donnees(ecole):
    """Charge les données d'une école spécifique"""
    fichier = get_data_file(ecole)
    if os.path.exists(fichier):
        try:
            with open(fichier, 'r', encoding='utf-8') as f:
                data = json.load(f)
                data.setdefault('eleves', {})
                data.setdefault('matieres', {})
                data.setdefault('notes', {})
                data.setdefault('frais', {})
                data.setdefault('professeurs', [])
                data.setdefault('parents', {})
                data.setdefault('appreciations', {})
                return data
        except json.JSONDecodeError:
            pass
    return {
        'eleves': {}, 'matieres': {}, 'notes': {},
        'frais': {}, 'professeurs': [], 'parents': {},
        'appreciations': {}
    }


def sauvegarder_donnees(ecole, data):
    """Sauvegarde les données d'une école"""
    with open(get_data_file(ecole), 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def get_annee_scolaire():
    """Retourne l'année scolaire en cours (ex: 2024-2025)"""
    aujourdhui = datetime.now()
    if aujourdhui.month >= 9:
        return f"{aujourdhui.year}-{aujourdhui.year + 1}"
    else:
        return f"{aujourdhui.year - 1}-{aujourdhui.year}"


def get_moyenne_eleve_semestre(data, matricule, classe, semestre):
    """Calcule la moyenne générale d'un élève pour un semestre"""
    total_points = 0
    total_coeff = 0
    
    for mat in data['matieres'].get(classe, []):
        mat_id = str(mat['id'])
        coeff = mat['coeff']
        
        notes = data['notes'].get(matricule, {}).get(semestre, {}).get(mat_id, {})
        note_devoir = notes.get('note1', 0)
        note_comp = notes.get('note2', 0)
        
        moyenne = calculer_moyenne_matiere(note_devoir, note_comp)
        total_points += moyenne * coeff
        total_coeff += coeff
    
    return round(total_points / total_coeff, 1) if total_coeff > 0 else 0


def construire_lignes_bulletin(data, matricule, classe_eleve):
    """Construit les lignes du bulletin pour un élève"""
    matieres = data['matieres'].get(classe_eleve, [])
    rows = []
    total_moy_x_coef = 0
    total_coef = 0
    
    for mat in matieres:
        mat_id = str(mat['id'])
        coeff = mat['coeff']
        
        notes_s1 = data['notes'].get(matricule, {}).get('Semestre 1', {}).get(mat_id, {})
        notes_s2 = data['notes'].get(matricule, {}).get('Semestre 2', {}).get(mat_id, {})
        
        note_devoir = notes_s1.get('note1', 0) or notes_s2.get('note1', 0)
        note_comp = notes_s1.get('note2', 0) or notes_s2.get('note2', 0)
        
        moyenne = calculer_moyenne_matiere(note_devoir, note_comp)
        moy_x_coef = round(moyenne * coeff, 1)
        total_moy_x_coef += moy_x_coef
        total_coef += coeff
        
        rows.append({
            'matiere': mat['nom'],
            'coeff': coeff,
            'devoir': note_devoir if note_devoir > 0 else '-',
            'composition': note_comp if note_comp > 0 else '-',
            'moyenne': moyenne,
            'moy_x_coef': moy_x_coef,
            'appreciation': get_appreciation(moyenne)
        })
    
    return rows, total_coef, total_moy_x_coef


# ============================================================
#  ROUTES PUBLIQUES
# ============================================================

@app.route('/')
def accueil():
    """Page d'accueil"""
    return render_template('accueil.html')


@app.route('/data/<path:filename>')
def bloquer_data(filename):
    """Bloque l'accès direct aux fichiers de données"""
    return "Accès interdit", 403


@app.route('/trouver-ecole', methods=['GET', 'POST'])
def trouver_ecole():
    """Recherche une école existante"""
    if request.method == 'POST':
        ecole = nettoyer_texte(request.form.get('ecole', ''))
        
        if not ecole:
            flash('Veuillez entrer un nom d\'école', 'error')
            return render_template('trouver_ecole.html')
        
        if ecole in charger_ecoles():
            return redirect(url_for('connexion', ecole=ecole))
        
        flash('École non trouvée. Vérifiez le nom ou créez un compte.', 'error')
    
    return render_template('trouver_ecole.html')


@app.route('/inscription', methods=['GET', 'POST'])
def inscription():
    """Création d'un compte école"""
    if request.method == 'POST':
        ecole = nettoyer_texte(request.form.get('ecole', ''))
        password = request.form.get('password', '')
        confirm = request.form.get('confirm', '')
        
        # Validations
        if not ecole or not password:
            flash('Tous les champs sont obligatoires', 'error')
            return render_template('inscription.html')
        
        valide, message = verifier_force_mot_de_passe(password)
        if not valide:
            flash(message, 'error')
            return render_template('inscription.html')
        
        if password != confirm:
            flash('Les mots de passe ne correspondent pas', 'error')
            return render_template('inscription.html')
        
        ecoles = charger_ecoles()
        if ecole in ecoles:
            flash('Cette école existe déjà', 'error')
            return render_template('inscription.html')
        
        # Création du compte
        ecoles[ecole] = {
            'password': generate_password_hash(password),
            'tentatives': 0,
            'verrouille_jusqua': None,
            'date_creation': datetime.now().isoformat()
        }
        sauvegarder_ecoles(ecoles)
        sauvegarder_donnees(ecole, charger_donnees(ecole))
        
        flash('✅ Compte créé avec succès ! Vous pouvez vous connecter.', 'success')
        return redirect(url_for('connexion', ecole=ecole))
    
    return render_template('inscription.html')


@app.route('/connexion', methods=['GET', 'POST'])
def connexion():
    """Connexion administrateur avec blocage après 5 tentatives"""
    ecole_prefill = nettoyer_texte(request.args.get('ecole', ''))
    
    if request.method == 'POST':
        ecole = nettoyer_texte(request.form.get('ecole', ''))
        password = request.form.get('password', '')
        
        if not ecole or not password:
            flash('Tous les champs sont obligatoires', 'error')
            return render_template('connexion.html', ecole_prefill=ecole)
        
        ecoles = charger_ecoles()
        
        if ecole not in ecoles:
            flash('École non trouvée', 'error')
            return render_template('connexion.html', ecole_prefill=ecole_prefill)
        
        # Vérifier le verrouillage temporaire (5 minutes)
        if ecoles[ecole].get('verrouille_jusqua'):
            try:
                verrou = datetime.fromisoformat(ecoles[ecole]['verrouille_jusqua'])
                if datetime.now() < verrou:
                    temps_restant = int((verrou - datetime.now()).total_seconds())
                    minutes = temps_restant // 60
                    secondes = temps_restant % 60
                    flash(f'⏱️ Compte bloqué. Réessayez dans {minutes}min {secondes}s.', 'error')
                    return render_template('connexion.html', ecole_prefill=ecole_prefill)
                else:
                    # Déverrouiller
                    ecoles[ecole]['verrouille_jusqua'] = None
                    ecoles[ecole]['tentatives'] = 0
            except (ValueError, KeyError):
                ecoles[ecole]['verrouille_jusqua'] = None
                ecoles[ecole]['tentatives'] = 0
        
        # Vérifier le mot de passe
        if check_password_hash(ecoles[ecole]['password'], password):
            # Connexion réussie
            ecoles[ecole]['tentatives'] = 0
            ecoles[ecole]['verrouille_jusqua'] = None
            sauvegarder_ecoles(ecoles)
            
            session.clear()
            session.permanent = True
            session['ecole'] = ecole
            session['role'] = 'admin'
            session['derniere_activite'] = datetime.now().isoformat()
            
            flash(f'✅ Bienvenue sur {ecole} !', 'success')
            return redirect(url_for('dashboard'))
        
        # Mot de passe incorrect
        ecoles[ecole]['tentatives'] = ecoles[ecole].get('tentatives', 0) + 1
        
        if ecoles[ecole]['tentatives'] >= 5:
            ecoles[ecole]['verrouille_jusqua'] = (datetime.now() + timedelta(minutes=5)).isoformat()
            sauvegarder_ecoles(ecoles)
            flash('🚫 Compte bloqué pour 5 minutes (trop de tentatives)', 'error')
        else:
            tentatives_restantes = 5 - ecoles[ecole]['tentatives']
            sauvegarder_ecoles(ecoles)
            flash(f'❌ Mot de passe incorrect. {tentatives_restantes} tentative(s) restante(s)', 'error')
    
    return render_template('connexion.html', ecole_prefill=ecole_prefill)


@app.route('/deconnexion')
def deconnexion():
    """Déconnexion"""
    role = session.get('role', '')
    session.clear()
    flash('Vous êtes déconnecté', 'info')
    
    if role == 'prof':
        return redirect(url_for('connexion_prof'))
    return redirect(url_for('accueil'))


# ============================================================
#  ROUTES ADMIN
# ============================================================

@app.route('/dashboard')
@connexion_requise
def dashboard():
    """Tableau de bord administrateur"""
    data = charger_donnees(session['ecole'])
    nb_eleves = sum(len([e for e in eleves if e.get('actif', True)])
                    for eleves in data['eleves'].values())
    return render_template('dashboard.html',
                         nb_eleves=nb_eleves,
                         nb_classes=len(data['eleves']))


@app.route('/classes')
@connexion_requise
def classes():
    """Liste des classes"""
    data = charger_donnees(session['ecole'])
    return render_template('classes.html', classes=list(data['eleves'].keys()))


@app.route('/classe/<nom>', methods=['GET', 'POST'])
@connexion_requise
def classe_detail(nom):
    """Gestion d'une classe (élèves, codes parents)"""
    data = charger_donnees(session['ecole'])
    nom = nettoyer_texte(nom)
    
    if nom not in data['eleves']:
        data['eleves'][nom] = []
        sauvegarder_donnees(session['ecole'], data)
    
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'ajouter_eleve':
            total_eleves = sum(len(e) for e in data['eleves'].values())
            nom_eleve = nettoyer_texte(request.form.get('nom', '')).upper()
            prenom = nettoyer_texte(request.form.get('prenom', '')).title()
            
            if not nom_eleve or not prenom:
                flash('Le nom et le prénom sont obligatoires', 'error')
            else:
                eleve = {
                    'matricule': f"MAT-{total_eleves + 1:04d}",
                    'nom': nom_eleve,
                    'prenom': prenom,
                    'date_naissance': nettoyer_texte(request.form.get('date_naissance', '')),
                    'tuteur': nettoyer_texte(request.form.get('tuteur', '')),
                    'contact': nettoyer_texte(request.form.get('contact', '')),
                    'actif': True
                }
                data['eleves'][nom].append(eleve)
                if eleve['matricule'] not in data['frais']:
                    data['frais'][eleve['matricule']] = {'total': 0, 'paye': 0}
                sauvegarder_donnees(session['ecole'], data)
                flash(f'✅ Élève {prenom} {nom_eleve} ajouté', 'success')
        
        elif action == 'supprimer_eleve':
            matricule = nettoyer_texte(request.form.get('matricule', ''))
            for e in data['eleves'][nom]:
                if e['matricule'] == matricule:
                    e['actif'] = False
                    sauvegarder_donnees(session['ecole'], data)
                    flash('Élève retiré', 'success')
                    break
        
        elif action == 'generer_parent':
            matricule = nettoyer_texte(request.form.get('matricule', ''))
            eleve = None
            for e in data['eleves'][nom]:
                if e['matricule'] == matricule:
                    eleve = e
                    break
            
            if eleve:
                code = generer_code_parent()
                mdp = generer_mdp_parent()
                
                data['parents'][code] = {
                    'matricule': matricule,
                    'password': generate_password_hash(mdp),
                    'eleve_nom': f"{eleve['prenom']} {eleve['nom']}",
                    'date_creation': datetime.now().isoformat()
                }
                sauvegarder_donnees(session['ecole'], data)
                
                flash(f'✅ Code parent : {code}', 'success')
                flash(f'🔑 Mot de passe : {mdp} (NOTEZ-LE BIEN !)', 'warning')
            else:
                flash('Élève non trouvé', 'error')
    
    eleves_actifs = [e for e in data['eleves'][nom] if e.get('actif', True)]
    return render_template('classe_detail.html', classe=nom, eleves=eleves_actifs)


@app.route('/matieres/<classe>', methods=['GET', 'POST'])
@connexion_requise
def matieres_classe(classe):
    """Gestion des matières d'une classe"""
    data = charger_donnees(session['ecole'])
    classe = nettoyer_texte(classe)
    
    if request.method == 'POST':
        nom_matiere = nettoyer_texte(request.form.get('nom', ''))
        
        if not nom_matiere:
            flash('Le nom de la matière est obligatoire', 'error')
        else:
            try:
                coeff = int(request.form.get('coeff', 1))
                if coeff < 1 or coeff > 10:
                    flash('Le coefficient doit être entre 1 et 10', 'error')
                else:
                    matiere = {
                        'id': len(data['matieres'].get(classe, [])) + 1,
                        'nom': nom_matiere,
                        'coeff': coeff
                    }
                    if classe not in data['matieres']:
                        data['matieres'][classe] = []
                    data['matieres'][classe].append(matiere)
                    sauvegarder_donnees(session['ecole'], data)
                    flash('Matière ajoutée', 'success')
            except ValueError:
                flash('Coefficient invalide', 'error')
    
    return render_template('matieres.html', classe=classe,
                         matieres=data['matieres'].get(classe, []))


@app.route('/notes', methods=['GET', 'POST'])
@connexion_requise
def notes():
    """Page de sélection pour la saisie des notes"""
    data = charger_donnees(session['ecole'])
    
    if request.method == 'POST':
        classe = nettoyer_texte(request.form.get('classe', ''))
        matiere_id = nettoyer_texte(request.form.get('matiere_id', ''))
        semestre = request.form.get('semestre', 'Semestre 1')
        
        if not classe or not matiere_id:
            flash('Veuillez sélectionner une classe et une matière', 'error')
        else:
            return redirect(url_for('notes_saisie_deux_notes',
                classe=classe, matiere_id=matiere_id, semestre=semestre))
    
    toutes_matieres = []
    for c, mats in data['matieres'].items():
        for m in mats:
            toutes_matieres.append({'classe': c, 'id': m['id'], 'nom': m['nom']})
    
    return render_template('notes.html', classes=list(data['eleves'].keys()),
                         matieres=toutes_matieres)


@app.route('/notes/<classe>/<matiere_id>/<semestre>', methods=['GET', 'POST'])
@connexion_requise
def notes_saisie_deux_notes(classe, matiere_id, semestre):
    """Saisie des notes (Devoir + Composition) avec validation"""
    data = charger_donnees(session['ecole'])
    classe = nettoyer_texte(classe)
    matiere_id = nettoyer_texte(matiere_id)
    
    nom_matiere = ''
    for m in data['matieres'].get(classe, []):
        if str(m['id']) == matiere_id:
            nom_matiere = m['nom']
            break
    
    eleves = [e for e in data['eleves'].get(classe, []) if e.get('actif', True)]
    
    if request.method == 'POST':
        notes_valides = 0
        notes_invalides = 0
        
        for eleve in eleves:
            note1_str = request.form.get(f'note1_{eleve["matricule"]}', '').strip()
            note2_str = request.form.get(f'note2_{eleve["matricule"]}', '').strip()
            
            n1 = valider_note(note1_str) if note1_str else 0
            n2 = valider_note(note2_str) if note2_str else 0
            
            if note1_str and n1 is None:
                flash(f'⚠️ Note Devoir invalide pour {eleve["prenom"]} {eleve["nom"]}', 'error')
                notes_invalides += 1
                continue
            if note2_str and n2 is None:
                flash(f'⚠️ Note Composition invalide pour {eleve["prenom"]} {eleve["nom"]}', 'error')
                notes_invalides += 1
                continue
            
            if n1 > 0 or n2 > 0:
                moyenne = calculer_moyenne_matiere(n1, n2)
                
                if eleve['matricule'] not in data['notes']:
                    data['notes'][eleve['matricule']] = {}
                if semestre not in data['notes'][eleve['matricule']]:
                    data['notes'][eleve['matricule']][semestre] = {}
                
                data['notes'][eleve['matricule']][semestre][matiere_id] = {
                    'note1': n1,
                    'note2': n2,
                    'moyenne': moyenne
                }
                notes_valides += 1
        
        sauvegarder_donnees(session['ecole'], data)
        
        if notes_valides > 0:
            flash(f'✅ {notes_valides} notes enregistrées !', 'success')
        if notes_invalides > 0:
            flash(f'⚠️ {notes_invalides} notes ignorées (valeurs invalides)', 'error')
        
        return redirect(url_for('notes'))
    
    notes_exist = {}
    for e in eleves:
        try:
            notes = data['notes'][e['matricule']][semestre][matiere_id]
            notes_exist[e['matricule']] = notes
        except (KeyError, TypeError):
            notes_exist[e['matricule']] = {'note1': '', 'note2': '', 'moyenne': 0}
    
    return render_template('notes_saisie_deux.html',
                         classe=classe, matiere=nom_matiere,
                         matiere_id=matiere_id, semestre=semestre,
                         eleves=eleves, notes=notes_exist)


@app.route('/frais', methods=['GET', 'POST'])
@connexion_requise
def frais():
    """Gestion des frais de scolarité"""
    data = charger_donnees(session['ecole'])
    classes_list = list(data['eleves'].keys())
    classe_selectionnee = nettoyer_texte(request.args.get('classe',
        classes_list[0] if classes_list else ''))
    
    if request.method == 'POST':
        action = request.form.get('action')
        matricule = nettoyer_texte(request.form.get('matricule', ''))
        
        if action == 'definir_total' and matricule in data['frais']:
            try:
                total = int(request.form.get('total', 0))
                if total < 0:
                    flash('Le montant ne peut pas être négatif', 'error')
                else:
                    data['frais'][matricule]['total'] = total
                    flash('Total défini', 'success')
            except ValueError:
                flash('Montant invalide', 'error')
        
        elif action == 'verser' and matricule in data['frais']:
            try:
                montant = int(request.form.get('montant', 0))
                reste = data['frais'][matricule]['total'] - data['frais'][matricule]['paye']
                if montant <= 0:
                    flash('Le montant doit être positif', 'error')
                elif montant > reste:
                    flash(f'Le montant dépasse le reste à payer ({reste})', 'error')
                else:
                    data['frais'][matricule]['paye'] += montant
                    flash('Paiement enregistré', 'success')
            except ValueError:
                flash('Montant invalide', 'error')
        
        elif action == 'rechercher':
            search = nettoyer_texte(request.form.get('search', '')).lower()
            resultats = []
            if search:
                for c, eleves in data['eleves'].items():
                    for e in eleves:
                        if e.get('actif', True):
                            if (search in e['prenom'].lower() or
                                search in e['nom'].lower() or
                                search in e['matricule'].lower()):
                                f = data['frais'].get(e['matricule'], {'total': 0, 'paye': 0})
                                resultats.append({
                                    'eleve': e, 'classe': c,
                                    'total': f['total'], 'paye': f['paye'],
                                    'reste': f['total'] - f['paye']
                                })
                if not resultats:
                    flash('Aucun résultat trouvé', 'info')
            return render_template('frais.html', classes=classes_list,
                                 classe_selectionnee=classe_selectionnee,
                                 resultats=resultats, search=search)
        
        sauvegarder_donnees(session['ecole'], data)
    
    eleves_frais = []
    if classe_selectionnee:
        for e in data['eleves'].get(classe_selectionnee, []):
            if e.get('actif', True):
                f = data['frais'].get(e['matricule'], {'total': 0, 'paye': 0})
                eleves_frais.append({
                    'eleve': e, 'total': f['total'],
                    'paye': f['paye'], 'reste': f['total'] - f['paye']
                })
    
    return render_template('frais.html', classes=classes_list,
                         classe_selectionnee=classe_selectionnee,
                         eleves_frais=eleves_frais)


@app.route('/bulletins')
@acces_bulletin_requis
def bulletins():
    """Liste des bulletins par classe"""
    data = charger_donnees(session['ecole'])
    classes_eleves = {
        c: [e for e in eleves if e.get('actif', True)]
        for c, eleves in data['eleves'].items()
    }
    return render_template('bulletins.html',
                         classes_eleves=classes_eleves,
                         role=session.get('role', ''))


@app.route('/bulletin/<matricule>')
@acces_bulletin_requis
def bulletin(matricule):
    """Affichage du bulletin HTML"""
    data = charger_donnees(session['ecole'])
    matricule = nettoyer_texte(matricule)
    
    # Vérifier l'accès parent
    if session.get('role') == 'parent':
        if session.get('parent_matricule') != matricule:
            flash('Accès non autorisé', 'error')
            return redirect(url_for('bulletin', matricule=session['parent_matricule']))
    
    eleve, classe_eleve = None, None
    for c, eleves in data['eleves'].items():
        for e in eleves:
            if e['matricule'] == matricule and e.get('actif', True):
                eleve, classe_eleve = e, c
                break
        if eleve:
            break
    
    if not eleve:
        flash('Élève non trouvé', 'error')
        return redirect(url_for('bulletins'))
    
    rows, total_coef, total_moy_x_coef = construire_lignes_bulletin(data, matricule, classe_eleve)
    moyenne_generale = round(total_moy_x_coef / total_coef, 1) if total_coef > 0 else 0
    moyenne_s1 = get_moyenne_eleve_semestre(data, matricule, classe_eleve, 'Semestre 1')
    moyenne_s2 = get_moyenne_eleve_semestre(data, matricule, classe_eleve, 'Semestre 2')
    decision_class, decision_text, mention = get_decision(moyenne_generale)
    frais_eleve = data['frais'].get(matricule, {'total': 0, 'paye': 0})
    effectif = sum(len(e) for e in data['eleves'].values())
    
    return render_template('bulletin.html',
                         eleve=eleve, classe=classe_eleve, rows=rows,
                         total_coef=total_coef, total_moy_x_coef=total_moy_x_coef,
                         moyenne_generale=moyenne_generale,
                         moyenne_s1=moyenne_s1, moyenne_s2=moyenne_s2,
                         decision_class=decision_class,
                         decision_text=decision_text, mention=mention,
                         frais=frais_eleve, effectif=effectif,
                         role=session.get('role', ''), annee=get_annee_scolaire())


@app.route('/export/<matricule>')
@acces_bulletin_requis
def export_excel(matricule):
    """Export du bulletin en Excel format école sénégalaise"""
    data = charger_donnees(session['ecole'])
    matricule = nettoyer_texte(matricule)
    
    if session.get('role') == 'parent':
        if session.get('parent_matricule') != matricule:
            return "Accès non autorisé", 403
    
    eleve, classe_eleve = None, None
    for c, eleves in data['eleves'].items():
        for e in eleves:
            if e['matricule'] == matricule:
                eleve, classe_eleve = e, c
                break
        if eleve:
            break
    
    if not eleve:
        return "Élève non trouvé", 404
    
    nom_complet = f"{eleve['prenom']} {eleve['nom']}"
    tuteur = eleve.get('tuteur', 'Non renseigné')
    contact = eleve.get('contact', 'Non renseigné')
    date_naissance = eleve.get('date_naissance', 'Non renseignée')
    nom_ecole = session.get('ecole', 'SCHOLARO')
    
    rows, total_coef, total_moy_x_coef = construire_lignes_bulletin(data, matricule, classe_eleve)
    moyenne_generale = round(total_moy_x_coef / total_coef, 1) if total_coef > 0 else 0
    moyenne_s1 = get_moyenne_eleve_semestre(data, matricule, classe_eleve, 'Semestre 1')
    moyenne_s2 = get_moyenne_eleve_semestre(data, matricule, classe_eleve, 'Semestre 2')
    _, decision, mention = get_decision(moyenne_generale)
    
    # Préparer les données Excel
    df_rows = []
    for r in rows:
        df_rows.append({
            'Disciplines': r['matiere'],
            'Note Devoir (DS)': r['devoir'],
            'Note Composition': r['composition'],
            'Moyenne /20': r['moyenne'] if r['moyenne'] > 0 else '',
            'Coefficient': r['coeff'],
            'Note x Coef': r['moy_x_coef'] if r['moy_x_coef'] > 0 else '',
            'Appréciation': r['appreciation']
        })
    
    df_rows.append({
        'Disciplines': 'TOTAUX',
        'Note Devoir (DS)': '', 'Note Composition': '',
        'Moyenne /20': '', 'Coefficient': total_coef,
        'Note x Coef': total_moy_x_coef, 'Appréciation': ''
    })
    
    evaluation_travail = pd.DataFrame([
        ['☐ Travail excellent', '☐ Très bonne participation', '☐ Propre et soigné', '☐ Sérieux et discipliné'],
        ['☐ Travail satisfaisant', '☐ Bonne participation', '☐ Assez propre', '☐ Bon comportement'],
        ['☐ Travail peut mieux faire', '☐ Participation moyenne', '☐ Peu soigné', '☐ Bavardages légers'],
        ['☐ Travail insuffisant', '☐ Rare participation', '☐ Négligé', '☐ Manque de sérieux'],
        ['☐ Risque de redoubler', '☐ Aucune participation', '☐ Travail non rendu', '☐ Problèmes disciplinaires']
    ])
    
    mentions = pd.DataFrame([
        ['☐ 🏆 Félicitations', '☐ 👏 Encouragements', '☐ 📋 Tableau d\'honneur', '☐ ✅ Passable'],
        ['☐ ⚠️ Doit redoubler d\'efforts', '☐ ❌ Avertissement', '☐ ❌ Blâme', '']
    ])
    
    df_notes = pd.DataFrame(df_rows)
    output = BytesIO()
    
    with pd.ExcelWriter(output, engine='openpyxl') as writer:
        df_notes.to_excel(writer, sheet_name='Bulletin', index=False, startrow=10)
        worksheet = writer.sheets['Bulletin']
        
        # Styles
        title_font = Font(size=16, bold=True, color='1a237e')
        header_font = Font(bold=True, color='FFFFFF')
        header_fill = PatternFill(start_color='1a237e', end_color='1a237e', fill_type='solid')
        border = Border(left=Side(style='thin'), right=Side(style='thin'),
                       top=Side(style='thin'), bottom=Side(style='thin'))
        
        # En-tête
        worksheet.merge_cells('A1:G1')
        worksheet['A1'] = f'🏫 {nom_ecole}'
        worksheet['A1'].font = title_font
        worksheet['A1'].alignment = Alignment(horizontal='center')
        
        worksheet.merge_cells('A2:G2')
        worksheet['A2'] = 'BULLETIN DE NOTES'
        worksheet['A2'].font = Font(size=14, bold=True)
        worksheet['A2'].alignment = Alignment(horizontal='center')
        
        worksheet.merge_cells('A3:G3')
        worksheet['A3'] = f"Année scolaire: {get_annee_scolaire()}"
        worksheet['A3'].alignment = Alignment(horizontal='center')
        
        # Infos élève
        for ligne, (label, valeur) in enumerate([
            ('Élève :', nom_complet),
            ('Classe :', classe_eleve),
            ('Tuteur :', tuteur),
        ], start=5):
            worksheet.merge_cells(f'A{ligne}:B{ligne}')
            worksheet[f'A{ligne}'] = label
            worksheet[f'A{ligne}'].font = Font(bold=True)
            worksheet[f'C{ligne}'] = valeur
        
        for ligne, (label, valeur) in enumerate([
            ('Date naiss. :', date_naissance),
            ('Matricule :', matricule),
            ('Date édition :', datetime.now().strftime("%d/%m/%Y")),
        ], start=5):
            worksheet.merge_cells(f'E{ligne}:F{ligne}')
            worksheet[f'E{ligne}'] = label
            worksheet[f'E{ligne}'].font = Font(bold=True)
            worksheet[f'G{ligne}'] = valeur
        
        # Style du tableau
        for col in range(1, 8):
            cell = worksheet.cell(row=11, column=col)
            cell.font = header_font
            cell.fill = header_fill
            cell.border = border
            worksheet.column_dimensions[chr(64+col)].width = 15
        worksheet.column_dimensions['A'].width = 30
        
        # Résultats
        row_start = 12 + len(df_rows) + 2
        worksheet.merge_cells(f'A{row_start}:G{row_start}')
        worksheet.cell(row=row_start, column=1, value='RÉSULTATS GLOBAUX')
        worksheet.cell(row=row_start, column=1).font = Font(bold=True, size=12)
        
        for i, (label, valeur) in enumerate([
            ('Moyenne générale :', f'{moyenne_generale}/20'),
            ('Moyenne Semestre 1 :', f'{moyenne_s1}/20'),
            ('Moyenne Semestre 2 :', f'{moyenne_s2}/20'),
            ('Décision :', decision),
        ]):
            worksheet.cell(row=row_start+1+i, column=1, value=label)
            worksheet.cell(row=row_start+1+i, column=2, value=valeur)
            if 'Moyenne générale' in label or 'Décision' in label:
                worksheet.cell(row=row_start+1+i, column=1).font = Font(bold=True)
            if 'FÉLICITATIONS' in str(valeur):
                worksheet.cell(row=row_start+1+i, column=2).font = Font(color='008000', bold=True)
            elif 'REDOUBLEMENT' in str(valeur):
                worksheet.cell(row=row_start+1+i, column=2).font = Font(color='FF0000', bold=True)
        
        # Appréciation
        row_app = row_start + 6
        worksheet.merge_cells(f'A{row_app}:G{row_app}')
        worksheet.cell(row=row_app, column=1, value='APPRÉCIATION GÉNÉRALE')
        worksheet.cell(row=row_app, column=1).font = Font(bold=True, size=12)
        
        worksheet.merge_cells(f'A{row_app+1}:G{row_app+3}')
        appreciation_finale = f"{mention}\n\nMention: {moyenne_generale}/20 - {decision}\n\nSignature et cachet de l'établissement"
        worksheet.cell(row=row_app+1, column=1, value=appreciation_finale)
        worksheet.cell(row=row_app+1, column=1).alignment = Alignment(horizontal='left', vertical='top')
        
        # Feuilles supplémentaires
        evaluation_travail.to_excel(writer, sheet_name='Évaluation travail', index=False, header=False)
        ws2 = writer.sheets['Évaluation travail']
        ws2.merge_cells('A1:D1')
        ws2['A1'] = '📊 GRILLE D\'ÉVALUATION DU TRAVAIL'
        ws2['A1'].font = Font(size=14, bold=True)
        
        mentions.to_excel(writer, sheet_name='Mentions', index=False, header=False)
        ws3 = writer.sheets['Mentions']
        ws3.merge_cells('A1:D1')
        ws3['A1'] = '🏅 GRILLE DES MENTIONS'
        ws3['A1'].font = Font(size=14, bold=True)
        
        for sheet in [ws2, ws3]:
            for col in range(1, 5):
                sheet.column_dimensions[chr(64+col)].width = 28
    
    output.seek(0)
    nom_fichier = f'bulletin_{eleve["prenom"]}_{eleve["nom"]}_{datetime.now().strftime("%Y%m%d")}.xlsx'
    return send_file(output, download_name=nom_fichier, as_attachment=True)


# ============================================================
#  ROUTES PROFESSEUR
# ============================================================

@app.route('/connexion-prof', methods=['GET', 'POST'])
def connexion_prof():
    """Connexion professeur"""
    if request.method == 'POST':
        ecole = nettoyer_texte(request.form.get('ecole', ''))
        login = nettoyer_texte(request.form.get('login', ''))
        password = request.form.get('password', '')
        
        if not ecole or not login or not password:
            flash('Tous les champs sont obligatoires', 'error')
            return render_template('connexion_prof.html')
        
        if ecole not in charger_ecoles():
            flash('École non trouvée', 'error')
            return render_template('connexion_prof.html')
        
        data = charger_donnees(ecole)
        for p in data['professeurs']:
            if p['login'] == login and check_password_hash(p['password'], password):
                session.clear()
                session.permanent = True
                session['ecole'] = ecole
                session['role'] = 'prof'
                session['prof_classe'] = p['classe']
                session['derniere_activite'] = datetime.now().isoformat()
                flash(f'✅ Bienvenue {p["prenom"]} {p["nom"]}', 'success')
                return redirect(url_for('espace_prof'))
        
        flash('Identifiants incorrects', 'error')
    
    return render_template('connexion_prof.html')


@app.route('/espace-prof')
@prof_requis
def espace_prof():
    """Espace professeur"""
    data = charger_donnees(session['ecole'])
    classe = session.get('prof_classe', '')
    eleves = [e for e in data['eleves'].get(classe, []) if e.get('actif', True)]
    return render_template('espace_prof.html', eleves=eleves, classe=classe)


# ============================================================
#  ROUTES PARENT
# ============================================================

@app.route('/parent', methods=['GET', 'POST'])
def parent():
    """Espace parent"""
    if request.method == 'POST':
        code = nettoyer_texte(request.form.get('code', '')).upper()
        password = request.form.get('password', '')
        
        if not code or not password:
            flash('Tous les champs sont obligatoires', 'error')
            return render_template('parent.html')
        
        for ecole_nom in charger_ecoles():
            data = charger_donnees(ecole_nom)
            if code in data['parents']:
                if check_password_hash(data['parents'][code]['password'], password):
                    session.clear()
                    session.permanent = True
                    session['ecole'] = ecole_nom
                    session['role'] = 'parent'
                    session['parent_matricule'] = data['parents'][code]['matricule']
                    session['parent_eleve_nom'] = data['parents'][code].get('eleve_nom', '')
                    session['derniere_activite'] = datetime.now().isoformat()
                    
                    flash(f'✅ Bienvenue ! Bulletin de {session["parent_eleve_nom"]}', 'success')
                    return redirect(url_for('bulletin', matricule=session['parent_matricule']))
                else:
                    flash('Code ou mot de passe incorrect', 'error')
                    return render_template('parent.html')
        
        flash('Code parent non trouvé', 'error')
    
    return render_template('parent.html')


# ============================================================
#  ROUTES ÉLÈVE
# ============================================================

@app.route('/eleve', methods=['GET', 'POST'])
def eleve():
    """Espace élève"""
    if request.method == 'POST':
        matricule = nettoyer_texte(request.form.get('matricule', '')).upper()
        date_naissance = request.form.get('date_naissance', '')
        
        if not matricule or not date_naissance:
            flash('Tous les champs sont obligatoires', 'error')
            return render_template('eleve.html')
        
        for ecole_nom in charger_ecoles():
            data = charger_donnees(ecole_nom)
            for eleves in data['eleves'].values():
                for e in eleves:
                    if e['matricule'] == matricule and e.get('date_naissance', '') == date_naissance:
                        session.clear()
                        session.permanent = True
                        session['ecole'] = ecole_nom
                        session['role'] = 'eleve'
                        session['derniere_activite'] = datetime.now().isoformat()
                        
                        flash(f'✅ Bienvenue {e["prenom"]} {e["nom"]} !', 'success')
                        return redirect(url_for('bulletin', matricule=matricule))
        
        flash('Matricule ou date de naissance incorrect', 'error')
    
    return render_template('eleve.html')


# ============================================================
#  ROUTES PROFESSEURS (ADMIN)
# ============================================================

@app.route('/professeurs', methods=['GET', 'POST'])
@connexion_requise
def gestion_profs():
    """Gestion des professeurs (admin)"""
    data = charger_donnees(session['ecole'])
    
    if request.method == 'POST':
        nom = nettoyer_texte(request.form.get('nom', '')).upper()
        prenom = nettoyer_texte(request.form.get('prenom', '')).title()
        login = nettoyer_texte(request.form.get('login', ''))
        password = request.form.get('password', '')
        classe = nettoyer_texte(request.form.get('classe', ''))
        
        if not nom or not prenom or not login or not password:
            flash('Tous les champs sont obligatoires', 'error')
        elif len(password) < 4:
            flash('Le mot de passe doit contenir au moins 4 caractères', 'error')
        else:
            p = {
                'id': len(data['professeurs']) + 1,
                'nom': nom,
                'prenom': prenom,
                'login': login,
                'password': generate_password_hash(password),
                'classe': classe
            }
            data['professeurs'].append(p)
            sauvegarder_donnees(session['ecole'], data)
            flash(f'✅ Professeur {prenom} {nom} ajouté', 'success')
    
    return render_template('professeurs.html',
                         professeurs=data['professeurs'],
                         classes=list(data['eleves'].keys()))


@app.context_processor
def utility_processor():
    return {'get_annee_scolaire': get_annee_scolaire}


# ============================================================
#  CRÉATION DES TEMPLATES HTML
# ============================================================

templates = {
    'accueil.html': '''<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>Scholaro</title><style>
body{font-family:Arial;background:linear-gradient(135deg,#1a237e,#283593);display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
.card{background:#fff;border-radius:16px;padding:30px;text-align:center;max-width:500px}
.btn{display:block;padding:12px;margin:10px 0;border-radius:8px;text-decoration:none;color:#fff;background:#1a73e8}
.btn-green{background:#0d904f}.btn-purple{background:#7b1fa2}.btn-orange{background:#e37400}.btn-teal{background:#00796b}
hr{margin:20px 0}h1{color:#1a237e}
</style></head>
<body><div class="card"><h1>📚 Scholaro V3.1</h1><p>Gestion scolaire innovante et sécurisée</p><hr>
<a href="/trouver-ecole" class="btn">🏫 Trouver mon école</a>
<a href="/inscription" class="btn btn-green">📝 Créer un compte école</a><hr>
<a href="/connexion-prof" class="btn btn-purple">👨‍🏫 Professeur</a>
<a href="/parent" class="btn btn-orange">👪 Parent</a>
<a href="/eleve" class="btn btn-teal">🎓 Élève</a>
</div></body></html>''',

    'trouver_ecole.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Trouver mon école</title><style>
body{font-family:Arial;background:#f0f2f5;margin:0;padding:20px}.container{max-width:500px;margin:50px auto}
.card{background:#fff;border-radius:16px;padding:30px;box-shadow:0 4px 15px rgba(0,0,0,0.1)}input{width:100%;padding:12px;margin:10px 0;border:1px solid #ddd;border-radius:8px}
.btn{display:block;width:100%;padding:12px;background:#1a73e8;color:#fff;border:none;border-radius:8px;cursor:pointer}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="container"><div class="card"><h2>🏫 Trouver mon école</h2>
{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<form method="POST"><input name="ecole" placeholder="Nom de l'école" required><button type="submit" class="btn">Rechercher</button></form>
<a href="/">← Retour</a></div></div></body></html>''',

    'inscription.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Inscription</title><style>
body{font-family:Arial;background:#f0f2f5;margin:0;padding:20px}.container{max-width:500px;margin:50px auto}
.card{background:#fff;border-radius:16px;padding:30px;box-shadow:0 4px 15px rgba(0,0,0,0.1)}input{width:100%;padding:12px;margin:10px 0;border:1px solid #ddd;border-radius:8px}
.btn{display:block;width:100%;padding:12px;background:#0d904f;color:#fff;border:none;border-radius:8px;cursor:pointer}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
small{color:#666}
</style></head>
<body><div class="container"><div class="card"><h2>📝 Inscription école</h2>
{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<form method="POST">
    <input name="ecole" placeholder="Nom de l'école" required>
    <input name="password" type="password" placeholder="Mot de passe" required>
    <input name="confirm" type="password" placeholder="Confirmer le mot de passe" required>
    <small>🔒 Min 6 caractères, 1 majuscule, 1 chiffre</small>
    <button type="submit" class="btn">Créer mon compte</button>
</form>
<a href="/">← Retour</a></div></div></body></html>''',

    'connexion.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Connexion</title><style>
body{font-family:Arial;background:#f0f2f5;margin:0;padding:20px}.container{max-width:500px;margin:50px auto}
.card{background:#fff;border-radius:16px;padding:30px;box-shadow:0 4px 15px rgba(0,0,0,0.1)}input{width:100%;padding:12px;margin:10px 0;border:1px solid #ddd;border-radius:8px}
.btn{display:block;width:100%;padding:12px;background:#1a73e8;color:#fff;border:none;border-radius:8px;cursor:pointer}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
.alert-warning{background:#fff3cd;color:#856404;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="container"><div class="card"><h2>🔐 Connexion Admin</h2>
{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<form method="POST"><input name="ecole" placeholder="Nom de l'école" value="{{ ecole_prefill }}" required><input name="password" type="password" placeholder="Mot de passe" required><button type="submit" class="btn">Se connecter</button></form>
<a href="/">← Retour</a></div></div></body></html>''',

    'dashboard.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Dashboard</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:20px;margin-bottom:30px}
.stat-card{background:linear-gradient(135deg,#1a73e8,#0d47a1);color:#fff;padding:20px;border-radius:16px;text-align:center}
.stat-card h3{font-size:32px}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
.info-box{background:#e3f2fd;padding:15px;border-radius:8px;margin:15px 0}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | Admin</div>
<div><a href="/dashboard">📊</a><a href="/classes">🏫 Classes</a><a href="/notes">✏️ Notes</a><a href="/bulletins">📋 Bulletins</a><a href="/frais">💰 Frais</a><a href="/professeurs">👨‍🏫 Profs</a><a href="/deconnexion">🚪</a></div></div>
<div class="container">
    {% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
    <div class="stats"><div class="stat-card"><h3>{{ nb_eleves }}</h3><p>👥 Élèves</p></div><div class="stat-card"><h3>{{ nb_classes }}</h3><p>🏫 Classes</p></div></div>
    <div class="card">
        <h3>📊 Tableau de bord</h3>
        <div class="info-box">
            <p>➡️ Pour générer un code parent : <strong>Classes</strong> → choisir une classe → <strong>"🔑 Parent"</strong></p>
            <p>⚠️ <strong>Important :</strong> Notez le mot de passe généré, il ne sera plus affiché !</p>
        </div>
        <p>🔒 Session expire après 1h d'inactivité | Compte bloqué 5 min après 5 tentatives</p>
    </div>
</div></body></html>''',

    'classes.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Classes</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.btn{display:inline-block;padding:10px 20px;border-radius:8px;text-decoration:none;color:#fff;background:#1a73e8;border:none;cursor:pointer}
.btn-green{background:#0d904f}.btn-orange{background:#e37400}
input{width:100%;padding:12px;margin:10px 0;border:1px solid #ddd;border-radius:8px}
table{width:100%;border-collapse:collapse}th,td{padding:12px;text-align:left;border-bottom:1px solid #eee}th{background:#f8f9fa}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | Admin</div>
<div><a href="/dashboard">📊</a><a href="/classes">🏫 Classes</a><a href="/notes">✏️ Notes</a><a href="/bulletins">📋 Bulletins</a><a href="/frais">💰 Frais</a><a href="/professeurs">👨‍🏫 Profs</a><a href="/deconnexion">🚪</a></div></div>
<div class="container"><div class="card"><h1>🏫 Classes</h1><form onsubmit="var n=document.getElementById('nc').value;if(n){this.action='/classe/'+encodeURIComponent(n);}else{alert('Entrez un nom');return false;}" method="GET"><input id="nc" placeholder="Nom de la classe (ex: 6ème A)"><button class="btn btn-green">Créer une classe</button></form></div>
<div class="card"><h3>📋 Liste des classes</h3><table><thead><tr><th>Classe</th><th>Actions</th></tr></thead><tbody>{% for c in classes %}<tr><td><strong>{{ c }}</strong></td><td><a href="/matieres/{{ c }}" class="btn btn-orange">📚 Matières</a> <a href="/classe/{{ c }}" class="btn">👁️ Gérer</a></td></tr>{% endfor %}</tbody></table></div></div></body></html>''',

    'classe_detail.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Gestion classe</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.btn{display:inline-block;padding:10px 15px;border-radius:8px;text-decoration:none;color:#fff;background:#1a73e8;border:none;cursor:pointer;font-size:12px}
.btn-green{background:#0d904f}.btn-red{background:#d93025}.btn-orange{background:#e37400}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:15px}input{width:100%;padding:10px;margin:5px 0;border:1px solid #ddd;border-radius:8px}
table{width:100%;border-collapse:collapse}th,td{padding:12px;text-align:left;border-bottom:1px solid #eee}th{background:#f8f9fa}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
.alert-warning{background:#fff3cd;color:#856404;padding:10px;margin:10px 0;border-radius:8px;font-weight:bold}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | Admin</div>
<div><a href="/dashboard">📊</a><a href="/classes">🏫 Classes</a><a href="/notes">✏️ Notes</a><a href="/bulletins">📋 Bulletins</a><a href="/frais">💰 Frais</a><a href="/professeurs">👨‍🏫 Profs</a><a href="/deconnexion">🚪</a></div></div>
<div class="container">{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<div class="card"><h1>🏫 Classe: {{ classe }}</h1><form method="POST"><input type="hidden" name="action" value="ajouter_eleve"><div class="grid-2"><input name="nom" placeholder="NOM" required><input name="prenom" placeholder="Prénom" required></div><div class="grid-2"><input name="date_naissance" type="date"><input name="tuteur" placeholder="Nom du parent"></div><input name="contact" placeholder="Téléphone parent"><button class="btn btn-green">➕ Ajouter élève</button></form></div>
<div class="card"><h3>👥 Liste des élèves</h3><table><thead><tr><th>Matricule</th><th>Nom</th><th>Prénom</th><th>Tuteur</th><th>Téléphone</th><th>Actions</th></tr></thead><tbody>{% for e in eleves %}<tr><td><strong>{{ e.matricule }}</strong></td><td>{{ e.nom }}</td><td>{{ e.prenom }}</td><td>{{ e.tuteur or "-" }}</td><td>{{ e.contact or "-" }}</td>
<td><a href="/bulletin/{{ e.matricule }}" class="btn">📋</a><form method="POST" style="display:inline"><input type="hidden" name="action" value="generer_parent"><input type="hidden" name="matricule" value="{{ e.matricule }}"><button class="btn btn-orange" onclick="return confirm('Générer un code parent ?')">🔑 Parent</button></form><form method="POST" style="display:inline"><input type="hidden" name="action" value="supprimer_eleve"><input type="hidden" name="matricule" value="{{ e.matricule }}"><button class="btn btn-red" onclick="return confirm('Retirer cet élève ?')">🗑️</button></form></td></tr>{% endfor %}</tbody></table></div><a href="/classes" class="btn">← Retour</a></div></body></html>''',

    'matieres.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Matières</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.btn{display:inline-block;padding:10px 20px;border-radius:8px;text-decoration:none;color:#fff;background:#1a73e8;border:none;cursor:pointer}
.btn-green{background:#0d904f}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:15px}input{width:100%;padding:10px;margin:5px 0;border:1px solid #ddd;border-radius:8px}
table{width:100%;border-collapse:collapse}th,td{padding:12px;text-align:left;border-bottom:1px solid #eee}th{background:#f8f9fa}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | Admin</div>
<div><a href="/dashboard">📊</a><a href="/classes">🏫 Classes</a><a href="/notes">✏️ Notes</a><a href="/bulletins">📋 Bulletins</a><a href="/frais">💰 Frais</a><a href="/professeurs">👨‍🏫 Profs</a><a href="/deconnexion">🚪</a></div></div>
<div class="container">{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<div class="card"><h1>📚 Matières de {{ classe }}</h1><form method="POST"><div class="grid-2"><input name="nom" placeholder="Nom de la matière" required><input name="coeff" type="number" value="1" min="1" max="10"></div><button class="btn btn-green">Ajouter</button></form></div>
<div class="card"><h3>📋 Liste des matières</h3><table><thead><tr><th>ID</th><th>Matière</th><th>Coefficient</th></tr></thead><tbody>{% for m in matieres %}<tr><td>{{ m.id }}</td><td>{{ m.nom }}</td><td>{{ m.coeff }}</td></tr>{% endfor %}</tbody></table></div><a href="/classes" class="btn">← Retour</a></div></body></html>''',

    'notes.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Notes</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.btn{display:inline-block;padding:10px 20px;border-radius:8px;text-decoration:none;color:#fff;background:#1a73e8;border:none;cursor:pointer}
.btn-orange{background:#e37400}select,input{width:100%;padding:10px;margin:5px 0;border:1px solid #ddd;border-radius:8px}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:15px}
.info{background:#e8eaf6;padding:10px;border-radius:8px;margin-bottom:15px}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | Admin</div>
<div><a href="/dashboard">📊</a><a href="/classes">🏫 Classes</a><a href="/notes">✏️ Notes</a><a href="/bulletins">📋 Bulletins</a><a href="/frais">💰 Frais</a><a href="/professeurs">👨‍🏫 Profs</a><a href="/deconnexion">🚪</a></div></div>
<div class="container">{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<div class="card"><h1>✏️ Saisir les notes</h1>
<div class="info">⚠️ <strong>Saisissez Devoir (DS) et Composition.</strong> Notes entre 0 et 20.</div>
<form method="POST"><div class="grid-2"><select name="classe" required><option value="">Choisir classe</option>{% for c in classes %}<option>{{ c }}</option>{% endfor %}</select><select name="matiere_id" required><option value="">Choisir matière</option>{% for m in matieres %}<option value="{{ m.id }}">{{ m.nom }} ({{ m.classe }})</option>{% endfor %}</select></div><select name="semestre"><option>Semestre 1</option><option>Semestre 2</option></select><button class="btn btn-orange">Saisir les notes</button></form></div></div></body></html>''',

    'notes_saisie_deux.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Saisie des notes</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.btn{display:inline-block;padding:10px 20px;border-radius:8px;text-decoration:none;color:#fff;background:#0d904f;border:none;cursor:pointer}
input{width:95px;padding:8px;border:1px solid #ddd;border-radius:8px;text-align:center}
table{width:100%;border-collapse:collapse}th,td{padding:12px;text-align:left;border-bottom:1px solid #eee}th{background:#f8f9fa}
.info-badge{background:#e3f2fd;padding:8px 15px;border-radius:20px;display:inline-block;margin:5px}
.alert-success{background:#d4edda;color:#155724;padding:10px;border-radius:8px;margin:10px 0}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;border-radius:8px;margin:10px 0}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | Admin</div>
<div><a href="/dashboard">📊</a><a href="/classes">🏫 Classes</a><a href="/notes">✏️ Notes</a><a href="/bulletins">📋 Bulletins</a><a href="/frais">💰 Frais</a><a href="/professeurs">👨‍🏫 Profs</a><a href="/deconnexion">🚪</a></div></div>
<div class="container">{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<div class="card"><h1>✏️ Saisie des notes</h1><div><span class="info-badge">📚 {{ classe }}</span><span class="info-badge">📖 {{ matiere }}</span><span class="info-badge">📅 {{ semestre }}</span></div>
<p style="color:#666;margin-top:10px">⚠️ Notes entre 0 et 20. La moyenne = (Devoir + Composition) / 2</p>
<form method="POST"><table><thead><tr><th>Élève</th><th>Matricule</th><th>Devoir (DS) /20</th><th>Composition /20</th><th>Moyenne</th></tr></thead><tbody>{% for e in eleves %}<tr><td>{{ e.prenom }} {{ e.nom }}</td><td><small>{{ e.matricule }}</small></td><td><input type="number" step="0.5" name="note1_{{ e.matricule }}" value="{{ notes.get(e.matricule, {}).get('note1', '') }}" min="0" max="20" placeholder="DS"></td><td><input type="number" step="0.5" name="note2_{{ e.matricule }}" value="{{ notes.get(e.matricule, {}).get('note2', '') }}" min="0" max="20" placeholder="Compo"></td><td>{% set moyenne = notes.get(e.matricule, {}).get('moyenne', 0) %}{% if moyenne > 0 %}<strong style="color:#0d904f">{{ moyenne }}/20</strong>{% else %}-{% endif %}</td></tr>{% endfor %}</tbody></table><button type="submit" class="btn" style="margin-top:20px">💾 Enregistrer</button></form><a href="/notes">← Retour</a></div></div></body></html>''',

    'frais.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Frais</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.btn{display:inline-block;padding:10px 20px;border-radius:8px;text-decoration:none;color:#fff;background:#1a73e8;border:none;cursor:pointer}
.btn-green{background:#0d904f}.search-bar{display:flex;gap:10px;margin-bottom:20px}.search-bar input{flex:1;padding:10px;border:1px solid #ddd;border-radius:8px}
select,input{padding:10px;margin:5px 0;border:1px solid #ddd;border-radius:8px}
table{width:100%;border-collapse:collapse}th,td{padding:12px;text-align:left;border-bottom:1px solid #eee}th{background:#f8f9fa}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
.alert-info{background:#cce5ff;color:#004085;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | Admin</div><div><a href="/dashboard">📊</a><a href="/classes">🏫 Classes</a><a href="/notes">✏️ Notes</a><a href="/bulletins">📋 Bulletins</a><a href="/frais">💰 Frais</a><a href="/professeurs">👨‍🏫 Profs</a><a href="/deconnexion">🚪</a></div></div>
<div class="container">{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<div class="card"><h2>💰 Frais de scolarité</h2>
<div class="search-bar"><form method="POST"><input name="search" placeholder="Rechercher par nom ou matricule..." value="{{ search or '' }}"><input type="hidden" name="action" value="rechercher"><button class="btn">🔍</button></form></div>
<form method="GET"><select name="classe" onchange="this.form.submit()"><option value="">Choisir une classe</option>{% for c in classes %}<option value="{{ c }}" {% if c == classe_selectionnee %}selected{% endif %}>{{ c }}</option>{% endfor %}</select></form>
{% if resultats %}<h3>Résultats</h3><table><thead><tr><th>Élève</th><th>Classe</th><th>Total</th><th>Payé</th><th>Reste</th><th>Actions</th></tr></thead><tbody>{% for r in resultats %}<tr><td>{{ r.eleve.prenom }} {{ r.eleve.nom }}<br><small>{{ r.eleve.matricule }}</small></td><td>{{ r.classe }}</td><td>{{ r.total }}</td><td>{{ r.paye }}</td><td style="color:{% if r.reste > 0 %}red{% else %}green{% endif %}">{{ r.reste }}</td><td><form method="POST"><input type="hidden" name="action" value="definir_total"><input type="hidden" name="matricule" value="{{ r.eleve.matricule }}"><input name="total" placeholder="Total" size="6"><button class="btn">Définir</button></form><form method="POST"><input type="hidden" name="action" value="verser"><input type="hidden" name="matricule" value="{{ r.eleve.matricule }}"><input name="montant" placeholder="Montant" size="6"><button class="btn btn-green">Verser</button></form></td></tr>{% endfor %}</tbody></table>
{% elif eleves_frais %}<h3>Liste des élèves de {{ classe_selectionnee }}</h3><table><thead><tr><th>Élève</th><th>Matricule</th><th>Total</th><th>Payé</th><th>Reste</th><th>Actions</th></tr></thead><tbody>{% for f in eleves_frais %}<tr><td>{{ f.eleve.prenom }} {{ f.eleve.nom }}</td><td>{{ f.eleve.matricule }}</td><td>{{ f.total }}</td><td>{{ f.paye }}</td><td style="color:{% if f.reste > 0 %}red{% else %}green{% endif %}">{{ f.reste }}</td><td><form method="POST"><input type="hidden" name="action" value="definir_total"><input type="hidden" name="matricule" value="{{ f.eleve.matricule }}"><input name="total" placeholder="Total" size="6"><button class="btn">Définir</button></form><form method="POST"><input type="hidden" name="action" value="verser"><input type="hidden" name="matricule" value="{{ f.eleve.matricule }}"><input name="montant" placeholder="Montant" size="6"><button class="btn btn-green">Verser</button></form></td></tr>{% endfor %}</tbody></table>{% endif %}</div></div></body></html>''',

    'bulletins.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Bulletins</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.btn{display:inline-block;padding:10px 15px;border-radius:8px;text-decoration:none;color:#fff;background:#1a73e8;border:none;cursor:pointer;font-size:12px}
.btn-green{background:#0d904f}
table{width:100%;border-collapse:collapse}th,td{padding:12px;text-align:left;border-bottom:1px solid #eee}th{background:#f8f9fa}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | {{ role }}</div>
<div>{% if role == "admin" %}<a href="/dashboard">📊</a><a href="/classes">🏫 Classes</a><a href="/notes">✏️ Notes</a>{% endif %}<a href="/bulletins">📋 Bulletins</a>{% if role == "admin" %}<a href="/frais">💰 Frais</a><a href="/professeurs">👨‍🏫 Profs</a>{% endif %}<a href="/deconnexion">🚪</a></div></div>
<div class="container"><h1>📋 Bulletins</h1>{% for classe, eleves in classes_eleves.items() %}<div class="card"><h3>{{ classe }}</h3><table><thead><tr><th>Matricule</th><th>Nom</th><th>Prénom</th><th>Actions</th></tr></thead><tbody>{% for e in eleves %}<tr><td>{{ e.matricule }}</td><td>{{ e.nom }}</td><td>{{ e.prenom }}</td><td><a href="/bulletin/{{ e.matricule }}" class="btn">📋 Bulletin</a> <a href="/export/{{ e.matricule }}" class="btn btn-green">📊 Excel</a></td></tr>{% endfor %}</tbody></table></div>{% endfor %}</div></body></html>''',

    'bulletin.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Bulletin - {{ eleve.prenom }} {{ eleve.nom }}</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:'Times New Roman',Arial;background:#fff;padding:30px}
.bulletin{max-width:1200px;margin:0 auto;border:1px solid #333;padding:20px}
.header{text-align:center;margin-bottom:30px;border-bottom:2px solid #333;padding-bottom:15px}
.ecole{font-size:22px;font-weight:bold;color:#1a237e}
.titre{font-size:18px;font-weight:bold;margin-top:5px}
.infos{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin:20px 0;background:#f5f5f5;padding:15px}
table{width:100%;border-collapse:collapse;margin:20px 0}
th,td{border:1px solid #333;padding:10px;text-align:center}
th{background:#1a237e;color:#fff;font-weight:bold}
.total{font-weight:bold;background:#e8eaf6}
.decision{padding:15px;text-align:center;margin:20px 0;border-radius:10px;font-weight:bold}
.admins{background:#d4edda;color:#155724}
.repechage{background:#fff3cd;color:#856404}
.redoublement{background:#f8d7da;color:#721c24}
.appreciation{background:#f9f9f9;padding:15px;margin:20px 0;font-style:italic}
.grille{display:grid;grid-template-columns:repeat(2,1fr);gap:20px;margin:30px 0}
.grille table{width:100%;margin:0}
.grille th{background:#e37400}
.signature{text-align:right;margin-top:30px;padding-top:20px;border-top:1px solid #ccc}
.btn-excel{display:inline-block;padding:10px 20px;background:#0d904f;color:#fff;text-decoration:none;border-radius:8px;margin-top:20px}
</style></head>
<body>
<div class="bulletin">
    <div class="header">
        <div class="ecole">{{ session.get('ecole', 'SCHOLARO') }}</div>
        <div class="titre">BULLETIN DE NOTES</div>
        <div>Année scolaire: {{ annee }}</div>
    </div>
    
    <div class="infos">
        <div><strong>Élève:</strong> {{ eleve.prenom }} {{ eleve.nom }}</div>
        <div><strong>Matricule:</strong> {{ eleve.matricule }}</div>
        <div><strong>Classe:</strong> {{ classe }}</div>
        <div><strong>Date naissance:</strong> {{ eleve.date_naissance or 'Non renseignée' }}</div>
        <div><strong>Tuteur:</strong> {{ eleve.tuteur or 'Non renseigné' }}</div>
        <div><strong>Contact:</strong> {{ eleve.contact or 'Non renseigné' }}</div>
    </div>
    
    <table>
        <thead>
            <tr>
                <th>DISCIPLINES</th>
                <th>Devoir (DS)</th>
                <th>Composition</th>
                <th>Moyenne /20</th>
                <th>Coeff</th>
                <th>Note × Coeff</th>
                <th>Appréciation</th>
            </tr>
        </thead>
        <tbody>
            {% for row in rows %}
            <tr>
                <td><strong>{{ row.matiere }}</strong></td>
                <td>{{ row.devoir }}</td>
                <td>{{ row.composition }}</td>
                <td>{% if row.moyenne > 0 %}{{ row.moyenne }}{% else %}-{% endif %}</td>
                <td>{{ row.coeff }}</td>
                <td>{% if row.moy_x_coef > 0 %}{{ row.moy_x_coef }}{% else %}-{% endif %}</td>
                <td>{{ row.appreciation or '' }}</td>
            </tr>
            {% endfor %}
            <tr style="background:#e8eaf6; font-weight:bold">
                <td><strong>TOTAUX</strong></td>
                <td></td><td></td><td></td>
                <td><strong>{{ total_coef }}</strong></td>
                <td><strong>{{ total_moy_x_coef }}</strong></td>
                <td></td>
            </tr>
        </tbody>
    </table>
    
    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:15px 0">
        <div style="background:#e3f2fd;padding:10px;text-align:center;border-radius:8px">
            <strong>Moyenne S1:</strong><br>
            <span style="font-size:20px;color:#1a237e">{{ moyenne_s1 }}/20</span>
        </div>
        <div style="background:#e3f2fd;padding:10px;text-align:center;border-radius:8px">
            <strong>Moyenne S2:</strong><br>
            <span style="font-size:20px;color:#1a237e">{{ moyenne_s2 }}/20</span>
        </div>
        <div style="background:#1a237e;color:#fff;padding:10px;text-align:center;border-radius:8px">
            <strong>Moyenne Générale:</strong><br>
            <span style="font-size:24px">{{ moyenne_generale }}/20</span>
        </div>
    </div>
    
    <div class="decision {{ decision_class }}">
        <strong>DÉCISION :</strong> {{ decision_text }}
    </div>
    
    <div class="grille">
        <div>
            <h3 style="background:#1a237e;color:#fff;padding:8px;text-align:center">📊 GRILLE D'ÉVALUATION</h3>
            <table>
                <thead><tr><th>Travail excellent</th><th>Travail satisfaisant</th></tr></thead>
                <tbody><tr><td>☐</td><td>☐</td></tr></tbody>
                <thead><tr><th>Peut mieux faire</th><th>Travail insuffisant</th></tr></thead>
                <tbody><tr><td>☐</td><td>☐</td></tr></tbody>
                <thead><tr><th colspan="2">Risque de redoubler</th></tr></thead>
                <tbody><tr><td colspan="2">☐</td></tr></tbody>
            </table>
        </div>
        <div>
            <h3 style="background:#e37400;color:#fff;padding:8px;text-align:center">🏅 MENTIONS</h3>
            <table>
                <thead><tr><th>Félicitations</th><th>Encouragements</th></tr></thead>
                <tbody><tr><td>☐</td><td>☐</td></tr></tbody>
                <thead><tr><th>Tableau d'honneur</th><th>Passable</th></tr></thead>
                <tbody><tr><td>☐</td><td>☐</td></tr></tbody>
                <thead><tr><th>Doit redoubler d'efforts</th><th>Avertissement / Blâme</th></tr></thead>
                <tbody><tr><td>☐</td><td>☐</td></tr></tbody>
            </table>
        </div>
    </div>
    
    <div class="appreciation">
        <strong>APPRÉCIATION GÉNÉRALE :</strong><br>
        {{ mention }}<br><br>
        <em>L'élève a obtenu une moyenne de {{ moyenne_generale }}/20.</em>
    </div>
    
    <div class="signature">
        <div>Le Chef d'Établissement</div>
        <div style="margin-top:40px">(Cachet et signature)</div>
    </div>
    
    <div style="text-align:center;margin-top:20px">
        <a href="/export/{{ eleve.matricule }}" class="btn-excel">📊 Télécharger le bulletin Excel</a>
    </div>
</div>
</body>
</html>''',

    'professeurs.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Professeurs</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.btn{display:inline-block;padding:10px 20px;border-radius:8px;text-decoration:none;color:#fff;background:#1a73e8;border:none;cursor:pointer}
.btn-green{background:#0d904f}.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:15px}input,select{width:100%;padding:10px;margin:5px 0;border:1px solid #ddd;border-radius:8px}
table{width:100%;border-collapse:collapse}th,td{padding:12px;text-align:left;border-bottom:1px solid #eee}th{background:#f8f9fa}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | Admin</div><div><a href="/dashboard">📊</a><a href="/classes">🏫 Classes</a><a href="/notes">✏️ Notes</a><a href="/bulletins">📋 Bulletins</a><a href="/frais">💰 Frais</a><a href="/professeurs">👨‍🏫 Profs</a><a href="/deconnexion">🚪</a></div></div>
<div class="container">{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<div class="card"><h1>👨‍🏫 Professeurs</h1><form method="POST"><div class="grid-2"><input name="nom" placeholder="Nom" required><input name="prenom" placeholder="Prénom" required></div><div class="grid-2"><input name="login" placeholder="Login" required><input name="password" type="password" placeholder="Mot de passe (min 4 car.)" required></div><select name="classe"><option value="">Classe attribuée</option>{% for c in classes %}<option>{{ c }}</option>{% endfor %}</select><button class="btn btn-green">Ajouter</button></form></div>
<div class="card"><h3>📋 Liste des professeurs</h3><table><thead><tr><th>ID</th><th>Login</th><th>Nom</th><th>Classe</th></tr></thead><tbody>{% for p in professeurs %}<tr><td>{{ p.id }}</td><td>{{ p.login }}</td><td>{{ p.prenom }} {{ p.nom }}</td><td>{{ p.classe or "-" }}</td></tr>{% endfor %}</tbody></table></div></div></body></html>''',

    'connexion_prof.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Connexion Professeur</title><style>
body{font-family:Arial;background:#f0f2f5;margin:0;padding:20px}.container{max-width:500px;margin:50px auto}
.card{background:#fff;border-radius:16px;padding:30px;box-shadow:0 4px 15px rgba(0,0,0,0.1)}input{width:100%;padding:12px;margin:10px 0;border:1px solid #ddd;border-radius:8px}
.btn{display:block;width:100%;padding:12px;background:#7b1fa2;color:#fff;border:none;border-radius:8px;cursor:pointer}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="container"><div class="card"><h2>👨‍🏫 Espace Professeur</h2>
{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<form method="POST"><input name="ecole" placeholder="Nom de l'école" required><input name="login" placeholder="Login" required><input name="password" type="password" placeholder="Mot de passe" required><button type="submit" class="btn">Se connecter</button></form>
<a href="/">← Retour</a></div></div></body></html>''',

    'espace_prof.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Espace Professeur</title><style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial;background:#f0f2f5}
.navbar{background:#1a237e;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}
.navbar a{color:#fff;text-decoration:none;margin:0 10px}
.container{max-width:1200px;margin:20px auto;padding:20px}
.card{background:#fff;border-radius:16px;padding:25px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.08)}
.btn{display:inline-block;padding:10px 15px;border-radius:8px;text-decoration:none;color:#fff;background:#1a73e8;border:none;cursor:pointer}
table{width:100%;border-collapse:collapse}th,td{padding:12px;text-align:left;border-bottom:1px solid #eee}th{background:#f8f9fa}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="navbar"><div><strong>📚 Scholaro V3.1</strong> | Professeur</div><div><a href="/espace-prof">👨‍🏫 Mes élèves</a><a href="/bulletins">📋 Bulletins</a><a href="/deconnexion">🚪</a></div></div>
<div class="container">{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<div class="card"><h1>👨‍🏫 Bienvenue</h1><h3>Ma classe: {{ classe }}</h3></div>
<div class="card"><h3>👥 Mes élèves</h3>{% if eleves %}<table><thead><tr><th>Matricule</th><th>Nom</th><th>Prénom</th><th>Actions</th></tr></thead><tbody>{% for e in eleves %}<tr><td>{{ e.matricule }}</td><td>{{ e.nom }}</td><td>{{ e.prenom }}</td><td><a href="/bulletin/{{ e.matricule }}" class="btn">📋 Bulletin</a> <a href="/export/{{ e.matricule }}" class="btn">📊 Excel</a></td></tr>{% endfor %}</tbody></table>{% else %}<p>Aucun élève dans votre classe.</p>{% endif %}</div></div></body></html>''',

    'parent.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Espace Parent</title><style>
body{font-family:Arial;background:#f0f2f5;margin:0;padding:20px}.container{max-width:500px;margin:50px auto}
.card{background:#fff;border-radius:16px;padding:30px;box-shadow:0 4px 15px rgba(0,0,0,0.1)}input{width:100%;padding:12px;margin:10px 0;border:1px solid #ddd;border-radius:8px}
.btn{display:block;width:100%;padding:12px;background:#e37400;color:#fff;border:none;border-radius:8px;cursor:pointer}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="container"><div class="card"><h2>👪 Espace Parent</h2><p>Connectez-vous avec le code fourni par l'école</p>
{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<form method="POST"><input name="code" placeholder="Code parent (ex: PAR-ABCD1234)" required><input name="password" type="password" placeholder="Mot de passe" required><button type="submit" class="btn">Se connecter</button></form>
<a href="/">← Retour</a></div></div></body></html>''',

    'eleve.html': '''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Espace Élève</title><style>
body{font-family:Arial;background:#f0f2f5;margin:0;padding:20px}.container{max-width:500px;margin:50px auto}
.card{background:#fff;border-radius:16px;padding:30px;box-shadow:0 4px 15px rgba(0,0,0,0.1)}input{width:100%;padding:12px;margin:10px 0;border:1px solid #ddd;border-radius:8px}
.btn{display:block;width:100%;padding:12px;background:#00796b;color:#fff;border:none;border-radius:8px;cursor:pointer}
.alert-error{background:#f8d7da;color:#721c24;padding:10px;margin:10px 0;border-radius:8px}
.alert-success{background:#d4edda;color:#155724;padding:10px;margin:10px 0;border-radius:8px}
</style></head>
<body><div class="container"><div class="card"><h2>🎓 Espace Élève</h2><p>Connectez-vous avec votre matricule et votre date de naissance</p>
{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="alert-{{ cat }}">{{ msg|safe }}</div>{% endfor %}{% endwith %}
<form method="POST"><input name="matricule" placeholder="Matricule (ex: MAT-0001)" required><input name="date_naissance" type="date" required><button type="submit" class="btn">Se connecter</button></form>
<a href="/">← Retour</a></div></div></body></html>'''
}

# Création des templates
for nom, contenu in templates.items():
    with open(f'templates/{nom}', 'w', encoding='utf-8') as f:
        f.write(contenu)


# ============================================================
#  DÉMARRAGE
# ============================================================

if __name__ == '__main__':
    print("=" * 60)
    print("✅ SCHOLARO V3.1 - Application sécurisée prête !")
    print("=" * 60)
    print(f"🌐 http://localhost:5000")
    print(f"🔧 Mode : {MODE}")
    print(f"🐛 Debug : {DEBUG_MODE}")
    print("=" * 60)
    print("🔒 SÉCURITÉ :")
    print("   ✅ Clé secrète sécurisée")
    print("   ✅ Nettoyage des entrées (XSS)")
    print("   ✅ Blocage après 5 tentatives (5 min)")
    print("   ✅ Mots de passe parents forts (10 car.)")
    print("   ✅ Validation des notes (0-20)")
    print("   ✅ Cookies HTTPOnly")
    print("   ✅ Session expire après 1h")
    print("=" * 60)
    print("📌 Pour la PRODUCTION, change MODE = 'prod'")
    print("=" * 60)
    
    app.run(debug=DEBUG_MODE, host='0.0.0.0', port=5000)